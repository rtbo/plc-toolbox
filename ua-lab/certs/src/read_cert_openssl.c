#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <stdlib.h>

static void print_x509_name(const char *label, const X509_NAME *name)
{
    if (!name)
    {
        printf("%s : (absent)\n", label);
        return;
    }

    char *oneline = X509_NAME_oneline(name, NULL, 0);
    if (oneline)
    {
        printf("%s : %s\n", label, oneline);
        OPENSSL_free(oneline);
    }

    int nid_list[] = {NID_commonName, NID_organizationName, NID_organizationalUnitName, NID_countryName};
    const char *nid_names[] = {"CN", "O", "OU", "C"};

    for (size_t i = 0; i < sizeof(nid_list) / sizeof(nid_list[0]); i++)
    {
        int idx = X509_NAME_get_index_by_NID(name, nid_list[i], -1);
        if (idx >= 0)
        {
            const X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, idx);
            const ASN1_STRING *data = X509_NAME_ENTRY_get_data(entry);
            printf("  - %s : %.*s\n",
                   nid_names[i],
                   ASN1_STRING_length(data),
                   ASN1_STRING_get0_data(data));
        }
    }
}

static void print_asn1_time(const char *label, const ASN1_TIME *t)
{
    BIO *mem = BIO_new(BIO_s_mem());
    if (!mem)
        return;

    if (ASN1_TIME_print(mem, t))
    {
        char buf[128] = {0};
        int len = BIO_read(mem, buf, sizeof(buf) - 1);
        if (len > 0)
        {
            printf("%s : %s\n", label, buf);
        }
    }
    BIO_free(mem);
}

static void print_serial(const X509 *cert)
{
    const ASN1_INTEGER *serial = X509_get0_serialNumber(cert);
    BIGNUM *bn = ASN1_INTEGER_to_BN(serial, NULL);
    if (bn)
    {
        char *hex = BN_bn2hex(bn);
        if (hex)
        {
            printf("Numéro de série : 0x%s\n", hex);
            OPENSSL_free(hex);
        }
        BN_free(bn);
    }
}

static void print_extensions(const X509 *cert)
{
    int ext_count = X509_get_ext_count(cert);
    printf("Extensions (%d) :\n", ext_count);

    for (int i = 0; i < ext_count; i++)
    {
        const X509_EXTENSION *ext = X509_get_ext(cert, i);
        const ASN1_OBJECT *obj = X509_EXTENSION_get_object(ext);

        int nid = OBJ_obj2nid(obj);
        switch (nid) {
            case NID_subject_alt_name:
                printf("  * Subject Alternative Name :\n");
                
                break;
        }

        char oid_name[128] = {0};
        OBJ_obj2txt(oid_name, sizeof(oid_name), obj, 0);
        int critical = X509_EXTENSION_get_critical(ext);

        printf("  * %s%s :\n", oid_name, critical ? " (critique)" : "");

        BIO *mem = BIO_new(BIO_s_mem());
        if (mem)
        {
            if (X509V3_EXT_print(mem, (X509_EXTENSION *)ext, 0, 6))
            {
                char buf[1024] = {0};
                int n;
                while ((n = BIO_read(mem, buf, sizeof(buf) - 1)) > 0)
                {
                    buf[n] = '\0';
                    printf("%s", buf);
                }
                printf("\n");
            }
            BIO_free(mem);
        }
    }
}

static X509 *load_der_certificate(const char *path)
{
    BIO *bio = BIO_new_file(path, "rb");
    if (!bio)
    {
        fprintf(stderr, "Impossible d'ouvrir le fichier : %s\n", path);
        return NULL;
    }

    X509 *cert = d2i_X509_bio(bio, NULL);
    BIO_free(bio);

    if (!cert)
    {
        fprintf(stderr, "Échec du décodage DER du certificat :\n");
        ERR_print_errors_fp(stderr);
        return NULL;
    }

    return cert;
}

int main(int argc, char **argv)
{
    if (argc < 2)
    {
        fprintf(stderr, "Usage : %s <chemin_certificat.der>\n", argv[0]);
        return EXIT_FAILURE;
    }

    X509 *cert = load_der_certificate(argv[1]);
    if (!cert)
    {
        return EXIT_FAILURE;
    }

    /* 1. Version X.509 (0 = v1, 2 = v3) */
    long version = X509_get_version(cert) + 1;
    printf("=== CERTIFICAT X.509 v%ld ===\n", version);
    print_serial(cert);

    /* 2. Identité (Subject) et Émetteur (Issuer) */
    const X509_NAME *subject = X509_get_subject_name(cert);
    const X509_NAME *issuer = X509_get_issuer_name(cert);
    print_x509_name("Sujet (Subject)", subject);
    print_x509_name("Émetteur (Issuer)", issuer);

    if (subject && issuer && X509_NAME_cmp(subject, issuer) == 0)
    {
        printf("Type d'émission : Autosigné (Subject == Issuer)\n");
    }

    /* 3. Validité */
    print_asn1_time("Valide à partir du", X509_get0_notBefore(cert));
    print_asn1_time("Valide jusqu'au   ", X509_get0_notAfter(cert));

    /* 4. Algorithme de signature du certificat */
    int sig_nid = X509_get_signature_nid(cert);
    printf("Algorithme de signature : %s\n", OBJ_nid2ln(sig_nid));

    /* 5. Extraction de la clé publique DEPUIS le certificat */
    EVP_PKEY *pkey = X509_get_pubkey(cert);
    if (!pkey)
    {
        fprintf(stderr, "Impossible d'extraire la clé publique du certificat :\n");
        ERR_print_errors_fp(stderr);
        X509_free(cert);
        return EXIT_FAILURE;
    }

    printf("\n=== CLÉ PUBLIQUE ===\n");
    printf("Type : %s\n", EVP_PKEY_get0_type_name(pkey));
    printf("Taille : %d bits (%d octets max par bloc/signature)\n",
           EVP_PKEY_get_bits(pkey),
           EVP_PKEY_get_size(pkey));

    /* 6. Extensions X.509v3 (BasicConstraints, KeyUsage, EKU, SAN, SKI...) */
    printf("\n=== EXTENSIONS ===\n");
    print_extensions(cert);

    /* Libération mémoire */
    EVP_PKEY_free(pkey);
    X509_free(cert);
    return EXIT_SUCCESS;
}
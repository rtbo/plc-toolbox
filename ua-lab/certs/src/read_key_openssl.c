#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>

static EVP_PKEY *load_der_private_key(const char *path)
{
    BIO *bio = BIO_new_file(path, "rb");
    if (!bio)
    {
        fprintf(stderr, "Impossible d'ouvrir le fichier : %s\n", path);
        return NULL;
    }

    /* d2i_AutoPrivateKey_bio détecte automatiquement le type de clé privée DER
     * (PKCS#8, RSA, EC, etc.) et avance le pointeur d'entrée proprement. */
    EVP_PKEY *pkey = d2i_PrivateKey_bio(bio, NULL);
    if (!pkey)
    {
        fprintf(stderr, "Erreur lors du décodage de la clé privée DER :\n");
        ERR_print_errors_fp(stderr);
    }

    BIO_free(bio);
    return pkey;
}



static EVP_PKEY *load_der_public_key(const char *path)
{
    BIO *bio = BIO_new_file(path, "rb");
    if (!bio)
    {
        fprintf(stderr, "Impossible d'ouvrir le fichier : %s\n", path);
        return NULL;
    }
    /* Lit l'identité du propriétaire de la clé publique (Subject) si disponible */

    /* d2i_PUBKEY_bio lit une clé publique DER au format SubjectPublicKeyInfo */
    EVP_PKEY *pkey = d2i_PUBKEY_bio(bio, NULL);
    if (!pkey)
    {
        fprintf(stderr, "Erreur lors du décodage de la clé publique DER :\n");
        ERR_print_errors_fp(stderr);
    }

    BIO_free(bio);
    return pkey;
}

int main(int argc, char **argv)
{
    if (argc < 3)
    {
        fprintf(stderr, "Usage : %s <private|public> <chemin_cle.der>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *mode = argv[1];
    const char *path = argv[2];
    EVP_PKEY *pkey = NULL;

    if (strcmp(mode, "private") == 0)
    {
        pkey = load_der_private_key(path);
    }
    else if (strcmp(mode, "public") == 0)
    {
        pkey = load_der_public_key(path);
    }
    else
    {
        fprintf(stderr, "Mode invalide : %s (attendu 'private' ou 'public')\n", mode);
        return EXIT_FAILURE;
    }

    if (!pkey)
    {
        return EXIT_FAILURE;
    }

    /* Taille maximale d'une sortie (ex. signature ou bloc chiffré brut) en octets */
    int max_size = EVP_PKEY_get_size(pkey);
    printf("Type de clé : %s\n", EVP_PKEY_get0_type_name(pkey));
    printf("EVP_PKEY_get_size : %d octets\n", max_size);

    if (max_size > 0)
    {
        unsigned char *buf = malloc((size_t)max_size);
        if (!buf)
        {
            perror("malloc");
            EVP_PKEY_free(pkey);
            return EXIT_FAILURE;
        }

        /* Exemple d'utilisation : buf est prêt pour recevoir une signature / opération */
        printf("Tampon alloué de %d octets.\n", max_size);

        free(buf);
    }

    EVP_PKEY_free(pkey);
    return EXIT_SUCCESS;
}

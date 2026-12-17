#include "open62541/types.h"
#include <stdio.h>
#include <stdlib.h>

#include <open62541/plugin/certificategroup_default.h>
#include <open62541/plugin/log.h>
#include <open62541/plugin/log_stdout.h>
#include <open62541/plugin/securitypolicy.h>
#include <open62541/server.h>
#include <open62541/server_config_default.h>

// Utility function to load a file into a UA_ByteString
static UA_ByteString loadFile(UA_String path) {
  char *cpath = (char *)UA_malloc(sizeof(char) * path.length + 1);
  memcpy(cpath, path.data, path.length);
  cpath[path.length] = '\0';

  FILE *f = fopen(cpath, "rb");

  UA_free(cpath);

  if (!f) {
      fprintf(stderr, "Failed to open file: %.*s\n", (int)path.length, path.data);
      exit(EXIT_FAILURE);
  }

  fseek(f, 0, SEEK_END);
  size_t size = ftell(f);
  fseek(f, 0, SEEK_SET);

  UA_ByteString buf;
  if (UA_ByteString_allocBuffer(&buf, size) != UA_STATUSCODE_GOOD) {
    fclose(f);
    return UA_BYTESTRING_NULL;
  }

  fread(buf.data, 1, size, f);
  fclose(f);
  return buf;
}

static UA_String makePath(const char *dir, const char *relpath) {
  char buf[256] = {0};
  snprintf(buf, sizeof(buf), "%s/%s", dir, relpath);
  UA_String result = UA_STRING_ALLOC(buf);
  return result;
}

static UA_ByteString loadResourceFile(const char *relpath) {
  const char *resourceDir = getenv("RESOURCE_DIR");
  if (!resourceDir) {
    fprintf(stderr, "RESOURCE_DIR environment variable is not set.\n");
    exit(EXIT_FAILURE);
  }

  UA_String path = makePath(resourceDir, relpath);
  UA_ByteString out = loadFile(path);
  UA_String_clear(&path);
  return out;
}

int main(void) {
  UA_ByteString certificate =
      loadResourceFile("certs/server_selfsigned.der");
  UA_ByteString privateKey = loadResourceFile("keys/server_key.der");

#define TRUSTED_CERTS_COUNT 2
  UA_ByteString trusted[TRUSTED_CERTS_COUNT];
  trusted[0] = loadResourceFile("certs/client_selfsigned.der");
  trusted[1] = loadResourceFile("certs/root_ca.der");

#define ISSUERS_CERTS_COUNT 1
  UA_ByteString issuers[ISSUERS_CERTS_COUNT];
  issuers[0] = loadResourceFile("certs/intermediate_ca.der");

  UA_Server *server = UA_Server_new();
  UA_ServerConfig *config = UA_Server_getConfig(server);

  UA_Logger logger = UA_Log_Stdout_withLevel(UA_LOGLEVEL_INFO);
  logger.clear = config->logging->clear;
  *config->logging = logger;

  UA_StatusCode retval = UA_ServerConfig_setDefaultWithSecurityPolicies(
      config, 4840, &certificate, &privateKey, &trusted[0], TRUSTED_CERTS_COUNT,
      &issuers[0], ISSUERS_CERTS_COUNT, NULL, 0);

  config->applicationDescription.applicationUri =
      UA_STRING_ALLOC("urn:plc-toolbox-testing:server");

  if (retval != UA_STATUSCODE_GOOD) {
    UA_LOG_INFO(&logger, UA_LOGCATEGORY_SERVER,
                "Erreur lors de l'activation de la securite !");
    UA_ByteString_clear(&certificate);
    UA_ByteString_clear(&privateKey);
    for (size_t i = 0; i < TRUSTED_CERTS_COUNT; i++) {
      UA_ByteString_clear(&trusted[i]);
    }
    for (size_t i = 0; i < ISSUERS_CERTS_COUNT; i++) {
      UA_ByteString_clear(&issuers[i]);
    }
    return (int)retval;
  }

  // Démarrage du serveur
  UA_Boolean running = true;
  retval = UA_Server_run(server, &running);

  UA_ByteString_clear(&certificate);
  UA_ByteString_clear(&privateKey);
  for (size_t i = 0; i < TRUSTED_CERTS_COUNT; i++) {
    UA_ByteString_clear(&trusted[i]);
  }
  for (size_t i = 0; i < ISSUERS_CERTS_COUNT; i++) {
    UA_ByteString_clear(&issuers[i]);
  }

  UA_Server_delete(server);
  return (int)retval;
}

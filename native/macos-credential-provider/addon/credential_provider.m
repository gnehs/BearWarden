#define NAPI_VERSION 8

#import <AuthenticationServices/AuthenticationServices.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <math.h>
#include <node_api.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <unistd.h>

typedef enum { StoreResultVoid, StoreResultState } StoreResultKind;

typedef struct {
  napi_deferred deferred;
  napi_threadsafe_function tsfn;
  StoreResultKind kind;
  const char *errorCode;
  bool enabled;
  bool supportsIncrementalUpdates;
} StoreCall;

static const char *ErrorCodeFor(NSError *error) {
  if ([error.domain isEqualToString:ASCredentialIdentityStoreErrorDomain] &&
      error.code == ASCredentialIdentityStoreErrorCodeStoreDisabled) {
    return "disabled";
  }
  return "internal";
}

static napi_value CreateCodedError(napi_env env, const char *code) {
  const char *message = strcmp(code, "disabled") == 0
                            ? "The credential identity store is disabled"
                            : "The credential identity store operation failed";
  napi_value codeValue, messageValue, error;
  napi_create_string_utf8(env, code, NAPI_AUTO_LENGTH, &codeValue);
  napi_create_string_utf8(env, message, NAPI_AUTO_LENGTH, &messageValue);
  napi_create_error(env, NULL, messageValue, &error);
  napi_set_named_property(env, error, "code", codeValue);
  return error;
}

static void SettleOnJSThread(napi_env env, napi_value js_callback, void *context, void *data) {
  StoreCall *call = data;
  if (env != NULL) {
    if (call->errorCode != NULL) {
      napi_reject_deferred(env, call->deferred, CreateCodedError(env, call->errorCode));
    } else if (call->kind == StoreResultState) {
      napi_value state, enabled, incremental;
      napi_create_object(env, &state);
      napi_get_boolean(env, call->enabled, &enabled);
      napi_get_boolean(env, call->supportsIncrementalUpdates, &incremental);
      napi_set_named_property(env, state, "enabled", enabled);
      napi_set_named_property(env, state, "supportsIncrementalUpdates", incremental);
      napi_resolve_deferred(env, call->deferred, state);
    } else {
      napi_value undefined;
      napi_get_undefined(env, &undefined);
      napi_resolve_deferred(env, call->deferred, undefined);
    }
  }
  free(call);
}

static StoreCall *StoreCallCreate(napi_env env, StoreResultKind kind, napi_value *promise) {
  StoreCall *call = calloc(1, sizeof(StoreCall));
  if (call == NULL) return NULL;
  call->kind = kind;
  napi_value resourceName;
  napi_create_string_utf8(env, "CredentialIdentityStore", NAPI_AUTO_LENGTH, &resourceName);
  if (napi_create_promise(env, &call->deferred, promise) != napi_ok) {
    free(call);
    return NULL;
  }
  if (napi_create_threadsafe_function(env, NULL, NULL, resourceName, 0, 1, NULL, NULL, NULL,
                                      SettleOnJSThread, &call->tsfn) != napi_ok) {
    napi_reject_deferred(env, call->deferred, CreateCodedError(env, "internal"));
    free(call);
    return NULL;
  }
  return call;
}

static void StoreCallFinish(StoreCall *call) {
  napi_threadsafe_function tsfn = call->tsfn;
  napi_call_threadsafe_function(tsfn, call, napi_tsfn_blocking);
  napi_release_threadsafe_function(tsfn, napi_tsfn_release);
}

static napi_value RejectedPromise(napi_env env, const char *code) {
  napi_deferred deferred;
  napi_value promise;
  napi_create_promise(env, &deferred, &promise);
  napi_reject_deferred(env, deferred, CreateCodedError(env, code));
  return promise;
}

static NSString *ReadString(napi_env env, napi_value value) {
  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok || type != napi_string) return nil;
  size_t length = 0;
  if (napi_get_value_string_utf8(env, value, NULL, 0, &length) != napi_ok) return nil;
  NSMutableData *buffer = [NSMutableData dataWithLength:length + 1];
  if (napi_get_value_string_utf8(env, value, buffer.mutableBytes, length + 1, &length) != napi_ok) {
    return nil;
  }
  return [[NSString alloc] initWithBytes:buffer.bytes length:length encoding:NSUTF8StringEncoding];
}

static NSString *ReadStringProperty(napi_env env, napi_value object, const char *name) {
  napi_value value;
  if (napi_get_named_property(env, object, name, &value) != napi_ok) return nil;
  return ReadString(env, value);
}

static bool ReadInteger(napi_env env, napi_value value, double minimum, double maximum, double *out) {
  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok || type != napi_number) return false;
  double number;
  if (napi_get_value_double(env, value, &number) != napi_ok) return false;
  if (!isfinite(number) || trunc(number) != number || number < minimum || number > maximum) return false;
  *out = number;
  return true;
}

static bool ReadRank(napi_env env, napi_value object, NSInteger *out) {
  napi_value value;
  double rank;
  if (napi_get_named_property(env, object, "rank", &value) != napi_ok ||
      !ReadInteger(env, value, (double)NSIntegerMin, (double)NSIntegerMax, &rank)) {
    return false;
  }
  *out = (NSInteger)rank;
  return true;
}

// Strict base64url without padding: canonical encodings only, so one value has one spelling.
static NSData *DecodeBase64URL(NSString *string, NSUInteger minimumLength, NSUInteger maximumLength) {
  if (string == nil || string.length % 4 == 1) return nil;
  NSCharacterSet *invalid =
      [[NSCharacterSet characterSetWithCharactersInString:
                           @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"] invertedSet];
  if ([string rangeOfCharacterFromSet:invalid].location != NSNotFound) return nil;
  NSMutableString *base64 = [[string stringByReplacingOccurrencesOfString:@"-" withString:@"+"] mutableCopy];
  [base64 replaceOccurrencesOfString:@"_" withString:@"/" options:0 range:NSMakeRange(0, base64.length)];
  while (base64.length % 4 != 0) [base64 appendString:@"="];
  NSData *data = [[NSData alloc] initWithBase64EncodedString:base64 options:0];
  if (data == nil || data.length < minimumLength || data.length > maximumLength ||
      ![[data base64EncodedStringWithOptions:0] isEqualToString:base64]) {
    return nil;
  }
  return data;
}

static bool IsRelyingPartyIdentifier(NSString *identifier) {
  if (identifier.length == 0 || identifier.length > 253) return false;
  NSCharacterSet *invalid =
      [[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyz0123456789.-"] invertedSet];
  return [identifier rangeOfCharacterFromSet:invalid].location == NSNotFound;
}

static ASCredentialServiceIdentifier *ReadServiceIdentifier(napi_env env, napi_value value) {
  NSString *type = ReadStringProperty(env, value, "type");
  NSString *identifier = ReadStringProperty(env, value, "identifier");
  if (identifier.length == 0) return nil;
  ASCredentialServiceIdentifierType serviceType;
  if ([type isEqualToString:@"domain"]) {
    serviceType = ASCredentialServiceIdentifierTypeDomain;
  } else if ([type isEqualToString:@"url"]) {
    serviceType = ASCredentialServiceIdentifierTypeURL;
  } else {
    return nil;
  }
  return [[ASCredentialServiceIdentifier alloc] initWithIdentifier:identifier type:serviceType];
}

static id<ASCredentialIdentity> ReadPasswordIdentity(napi_env env, napi_value value) {
  ASCredentialServiceIdentifier *service = ReadServiceIdentifier(env, value);
  NSString *user = ReadStringProperty(env, value, "user");
  NSString *recordIdentifier = ReadStringProperty(env, value, "recordIdentifier");
  NSInteger rank;
  if (service == nil || user == nil || recordIdentifier.length == 0 || !ReadRank(env, value, &rank)) {
    return nil;
  }
  ASPasswordCredentialIdentity *identity =
      [[ASPasswordCredentialIdentity alloc] initWithServiceIdentifier:service
                                                                 user:user
                                                     recordIdentifier:recordIdentifier];
  identity.rank = rank;
  return identity;
}

// macOS 14 has no one-time code identities, so there they are skipped rather than rejected.
static id ReadOneTimeCodeIdentity(napi_env env, napi_value value) {
  ASCredentialServiceIdentifier *service = ReadServiceIdentifier(env, value);
  NSString *label = ReadStringProperty(env, value, "label");
  NSString *recordIdentifier = ReadStringProperty(env, value, "recordIdentifier");
  NSInteger rank;
  if (service == nil || label == nil || recordIdentifier.length == 0 || !ReadRank(env, value, &rank)) {
    return nil;
  }
  if (@available(macOS 15.0, *)) {
    ASOneTimeCodeCredentialIdentity *identity =
        [[ASOneTimeCodeCredentialIdentity alloc] initWithServiceIdentifier:service
                                                                     label:label
                                                          recordIdentifier:recordIdentifier];
    identity.rank = rank;
    return identity;
  }
  return [NSNull null];
}

static id<ASCredentialIdentity> ReadPasskeyIdentity(napi_env env, napi_value value) {
  NSString *rpId = ReadStringProperty(env, value, "rpId");
  NSString *userName = ReadStringProperty(env, value, "userName");
  NSData *credentialId = DecodeBase64URL(ReadStringProperty(env, value, "credentialId"), 1, 1023);
  NSData *userHandle = DecodeBase64URL(ReadStringProperty(env, value, "userHandle"), 1, 64);
  NSString *recordIdentifier = ReadStringProperty(env, value, "recordIdentifier");
  NSInteger rank;
  if (!IsRelyingPartyIdentifier(rpId) || userName == nil || credentialId == nil || userHandle == nil ||
      recordIdentifier.length == 0 || !ReadRank(env, value, &rank)) {
    return nil;
  }
  ASPasskeyCredentialIdentity *identity =
      [[ASPasskeyCredentialIdentity alloc] initWithRelyingPartyIdentifier:rpId
                                                                 userName:userName
                                                             credentialID:credentialId
                                                               userHandle:userHandle
                                                         recordIdentifier:recordIdentifier];
  identity.rank = rank;
  return identity;
}

/// Returns the identity, `NSNull` for one this system cannot store, or nil when it is malformed.
static id ReadIdentity(napi_env env, napi_value value) {
  napi_valuetype valueType;
  if (napi_typeof(env, value, &valueType) != napi_ok || valueType != napi_object) return nil;
  NSString *kind = ReadStringProperty(env, value, "kind");
  if ([kind isEqualToString:@"password"]) return ReadPasswordIdentity(env, value);
  if ([kind isEqualToString:@"one-time-code"]) return ReadOneTimeCodeIdentity(env, value);
  if ([kind isEqualToString:@"passkey"]) return ReadPasskeyIdentity(env, value);
  return nil;
}

static napi_value GetState(napi_env env, napi_callback_info info) {
  napi_value promise;
  StoreCall *call = StoreCallCreate(env, StoreResultState, &promise);
  if (call == NULL) return RejectedPromise(env, "internal");
  [ASCredentialIdentityStore.sharedStore
      getCredentialIdentityStoreStateWithCompletion:^(ASCredentialIdentityStoreState *state) {
        call->enabled = state.enabled;
        call->supportsIncrementalUpdates = state.supportsIncrementalUpdates;
        StoreCallFinish(call);
      }];
  return promise;
}

static void FinishWithStoreResult(StoreCall *call, BOOL success, NSError *error) {
  if (!success) call->errorCode = ErrorCodeFor(error);
  StoreCallFinish(call);
}

static napi_value ReplaceIdentities(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  bool isArray = false;
  uint32_t count = 0;
  if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc != 1 ||
      napi_is_array(env, argv[0], &isArray) != napi_ok || !isArray ||
      napi_get_array_length(env, argv[0], &count) != napi_ok) {
    return RejectedPromise(env, "internal");
  }
  NSMutableArray<id<ASCredentialIdentity>> *identities = [NSMutableArray arrayWithCapacity:count];
  for (uint32_t index = 0; index < count; index++) {
    napi_value element;
    if (napi_get_element(env, argv[0], index, &element) != napi_ok) return RejectedPromise(env, "internal");
    id identity = ReadIdentity(env, element);
    if (identity == nil) return RejectedPromise(env, "internal");
    if (identity != [NSNull null]) [identities addObject:identity];
  }

  napi_value promise;
  StoreCall *call = StoreCallCreate(env, StoreResultVoid, &promise);
  if (call == NULL) return RejectedPromise(env, "internal");
  [ASCredentialIdentityStore.sharedStore replaceCredentialIdentityEntries:identities
                                                               completion:^(BOOL success, NSError *error) {
                                                                 FinishWithStoreResult(call, success, error);
                                                               }];
  return promise;
}

static napi_value RemoveAllIdentities(napi_env env, napi_callback_info info) {
  napi_value promise;
  StoreCall *call = StoreCallCreate(env, StoreResultVoid, &promise);
  if (call == NULL) return RejectedPromise(env, "internal");
  [ASCredentialIdentityStore.sharedStore removeAllCredentialIdentitiesWithCompletion:^(BOOL success, NSError *error) {
    FinishWithStoreResult(call, success, error);
  }];
  return promise;
}

static bool PeerSatisfiesRequirement(int fd, NSString *requirementText) {
  struct xucred credentials;
  socklen_t length = sizeof(credentials);
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &credentials, &length) != 0 ||
      length != sizeof(credentials) || credentials.cr_version != XUCRED_VERSION ||
      credentials.cr_uid != getuid()) {
    return false;
  }

  audit_token_t token;
  length = sizeof(token);
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) != 0 || length != sizeof(token)) {
    return false;
  }

  NSDictionary *attributes = @{
    (__bridge NSString *)kSecGuestAttributeAudit : [NSData dataWithBytes:&token length:sizeof(token)]
  };
  SecCodeRef code = NULL;
  if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes, kSecCSDefaultFlags, &code) !=
      errSecSuccess) {
    return false;
  }
  SecRequirementRef requirement = NULL;
  bool satisfied =
      SecRequirementCreateWithString((__bridge CFStringRef)requirementText, kSecCSDefaultFlags, &requirement) ==
          errSecSuccess &&
      SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement) == errSecSuccess;
  if (requirement != NULL) CFRelease(requirement);
  CFRelease(code);
  return satisfied;
}

static napi_value VerifyPeer(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  double fd = -1;
  NSString *requirement = nil;
  bool satisfied = napi_get_cb_info(env, info, &argc, argv, NULL, NULL) == napi_ok && argc == 2 &&
                   ReadInteger(env, argv[0], 0, INT32_MAX, &fd) && (requirement = ReadString(env, argv[1])) &&
                   requirement.length > 0 && PeerSatisfiesRequirement((int)fd, requirement);
  napi_value result;
  napi_get_boolean(env, satisfied, &result);
  return result;
}

NAPI_MODULE_INIT() {
  napi_property_descriptor properties[] = {
      {"getState", NULL, GetState, NULL, NULL, NULL, napi_enumerable, NULL},
      {"replaceIdentities", NULL, ReplaceIdentities, NULL, NULL, NULL, napi_enumerable, NULL},
      {"removeAllIdentities", NULL, RemoveAllIdentities, NULL, NULL, NULL, napi_enumerable, NULL},
      {"verifyPeer", NULL, VerifyPeer, NULL, NULL, NULL, napi_enumerable, NULL},
  };
  napi_define_properties(env, exports, sizeof(properties) / sizeof(properties[0]), properties);
  return exports;
}

#ifdef PUTTY_CAC

#include <windows.h>
#include <stdio.h>
#include <malloc.h>

#pragma comment(lib,"crypt32.lib")
#pragma comment(lib,"credui.lib")

#include "ssh.h"
#include "mpint.h"
#include "ecc.h"

#define DEFINE_VARIABLES
#include "cert_pkcs.h"
#undef DEFINE_VARIABLES

#include "cert_common.h"

// required to be defined by pkcs headers
#define CK_PTR *
#define NULL_PTR 0

// required to be defined by pkcs headers
#define CK_DECLARE_FUNCTION(returnType, name) \
	returnType __declspec(dllimport) name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) \
	returnType __declspec(dllimport) (* name)
#define CK_CALLBACK_FUNCTION(returnType, name) \
    returnType (* name)

// required to be defined by pkcs headers
#pragma pack(push, cryptoki, 1)
#include "pkcs\pkcs11.h"
#pragma pack(pop, cryptoki)

#define PKCS_MAX_ECDSA_COORDINATE_SIZE 66

static CK_SLOT_ID* pkcs_get_slot_list(CK_FUNCTION_LIST_PTR pFunctionList, CK_ULONG_PTR piSlotCount)
{
	*piSlotCount = 0;
	CK_ULONG iCapacity = 0;
	if (pFunctionList->C_GetSlotList(CK_TRUE, NULL, &iCapacity) != CKR_OK || iCapacity == 0 ||
		iCapacity > SIZE_MAX / sizeof(CK_SLOT_ID))
	{
		return NULL;
	}

	CK_SLOT_ID* pSlotList = NULL;
	for (unsigned iAttempt = 0; iAttempt < 3; iAttempt++)
	{
		CK_SLOT_ID* pLargerSlotList = realloc(pSlotList, iCapacity * sizeof(CK_SLOT_ID));
		if (pLargerSlotList == NULL)
		{
			free(pSlotList);
			return NULL;
		}
		pSlotList = pLargerSlotList;

		CK_ULONG iSlotCount = iCapacity;
		CK_RV iResult = pFunctionList->C_GetSlotList(CK_TRUE, pSlotList, &iSlotCount);
		if (iResult == CKR_OK && iSlotCount > 0 && iSlotCount <= iCapacity)
		{
			*piSlotCount = iSlotCount;
			return pSlotList;
		}
		if (iResult != CKR_BUFFER_TOO_SMALL || iSlotCount <= iCapacity ||
			iSlotCount > SIZE_MAX / sizeof(CK_SLOT_ID))
		{
			free(pSlotList);
			return NULL;
		}
		iCapacity = iSlotCount;
	}
	free(pSlotList);
	return NULL;
}

typedef struct
{
	CK_FUNCTION_LIST_PTR functions;
	LPCSTR library;
	CK_SLOT_ID slot;
	CK_SESSION_HANDLE session;
	CK_OBJECT_HANDLE certificate;
} pkcs_token;

static CK_FUNCTION_LIST_PTR cert_pkcs_load_library(LPCSTR szLibrary);

static LPBYTE pkcs_get_attribute_value(pkcs_token *token, CK_OBJECT_HANDLE object,
	CK_ATTRIBUTE_TYPE type, CK_ULONG_PTR size)
{
	// The attribute can change between the size and value queries.
	CK_ATTRIBUTE attr = { type, NULL_PTR, 0 };
	CK_C_GetAttributeValue getAttribute = token->functions->C_GetAttributeValue;
	CK_RV result = getAttribute(token->session, object, &attr, 1);
	if (result != CKR_OK || !attr.ulValueLen || attr.ulValueLen == CK_UNAVAILABLE_INFORMATION)
		return NULL;

	CK_ULONG capacity = attr.ulValueLen;
	attr.pValue = malloc(capacity);
	if (!attr.pValue) return NULL;

	result = getAttribute(token->session, object, &attr, 1);
	if (result != CKR_OK || !attr.ulValueLen || attr.ulValueLen > capacity)
	{
		free(attr.pValue);
		return NULL;
	}

	*size = attr.ulValueLen;
	return attr.pValue;
}

static PCCERT_CONTEXT pkcs_get_cert_from_token(pkcs_token *token, CK_OBJECT_HANDLE object)
{
	CK_ULONG size;
	LPBYTE value = pkcs_get_attribute_value(token, object, CKA_VALUE, &size);
	if (!value) return NULL;

	PCCERT_CONTEXT cert = CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, value, size);
	free(value);
	if (!cert) return NULL;

	// Keep the library path with the certificate when it is copied to a selection store.
	WCHAR *path = dup_mb_to_wc(CP_ACP, token->library);
	CRYPT_DATA_BLOB blob = { (DWORD)((wcslen(path) + 1) * sizeof(WCHAR)), (PBYTE)path };
	BOOL ok = CertSetCertificateContextProperty(cert, CERT_PVK_FILE_PROP_ID, 0, &blob);
	sfree(path);
	if (!ok)
	{
		CertFreeCertificateContext(cert);
		return NULL;
	}
	return cert;
}

static BOOL pkcs_open_slot(pkcs_token *token, CK_SLOT_ID slot)
{
	token->slot = slot;
	CK_C_OpenSession openSession = token->functions->C_OpenSession;
	CK_RV result = openSession(slot, CKF_SERIAL_SESSION, NULL, NULL, &token->session);

	// Some tokens only allow read-write sessions.
	if (result != CKR_OK)
		result = openSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &token->session);
	return result == CKR_OK;
}

// Return the matching certificate or copy every public certificate into the supplied store.
static PCCERT_CONTEXT pkcs_read_certificates(pkcs_token *token, LPCBYTE thumb, HCERTSTORE store, DWORD disposition)
{
	CK_BBOOL bFalse = CK_FALSE, bTrue = CK_TRUE;
	CK_OBJECT_CLASS type = CKO_CERTIFICATE;
	CK_ATTRIBUTE criteria[] = {
		{ CKA_CLASS, &type, sizeof(type) },
		{ CKA_TOKEN, &bTrue, sizeof(bTrue) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) }
	};
	CK_FUNCTION_LIST_PTR functions = token->functions;
	if (functions->C_FindObjectsInit(token->session, criteria, _countof(criteria)) != CKR_OK)
		return NULL;

	PCCERT_CONTEXT match = NULL;
	CK_OBJECT_HANDLE objects[16];
	while (!match)
	{
		CK_ULONG count = 0;
		CK_RV result = functions->C_FindObjects(token->session, objects, _countof(objects), &count);
		if (result != CKR_OK || !count || count > _countof(objects))
			break;

		for (CK_ULONG i = 0; i < count; i++)
		{
			PCCERT_CONTEXT cert = pkcs_get_cert_from_token(token, objects[i]);
			if (!cert) continue;

			if (thumb && cert_context_matches_sha1(cert, thumb))
			{
				token->certificate = objects[i];
				match = cert;
				break;
			}

			if (store)
				CertAddCertificateContextToStore(store, cert, disposition, NULL);
			CertFreeCertificateContext(cert);
		}
	}

	if (functions->C_FindObjectsFinal(token->session) != CKR_OK && match)
	{
		CertFreeCertificateContext(match);
		return NULL;
	}
	return match;
}

static PCCERT_CONTEXT pkcs_open_certificate(LPCSTR selector, pkcs_token *token)
{
	BYTE thumb[SHA1_BINARY_SIZE];
	if (!cert_parse_sha1_selector(selector, IDEN_PKCS, '=', thumb, &token->library)) return NULL;
	token->functions = cert_pkcs_load_library(token->library);
	if (!token->functions) return NULL;

	// Keep the matching session open so object handles and key IDs stay local to the selected slot.
	CK_ULONG count;
	CK_SLOT_ID *slots = pkcs_get_slot_list(token->functions, &count);
	PCCERT_CONTEXT cert = NULL;
	for (CK_ULONG i = 0; i < count; i++)
	{
		if (!pkcs_open_slot(token, slots[i])) continue;
		cert = pkcs_read_certificates(token, thumb, NULL, 0);
		if (cert) break;
		token->functions->C_CloseSession(token->session);
	}
	free(slots);
	return cert;
}

static CK_RV pkcs_find_key(pkcs_token *token, CK_OBJECT_CLASS keyClass, CK_KEY_TYPE type,
	CK_ATTRIBUTE match, CK_OBJECT_HANDLE_PTR key)
{
	CK_ATTRIBUTE criteria[] = {
		{ CKA_CLASS, &keyClass, sizeof(keyClass) },
		{ CKA_KEY_TYPE, &type, sizeof(type) },
		match
	};
	CK_FUNCTION_LIST_PTR functions = token->functions;
	*key = CK_INVALID_HANDLE;
	CK_RV result = functions->C_FindObjectsInit(token->session, criteria, _countof(criteria));
	if (result != CKR_OK) return result;

	CK_ULONG count = 0;
	result = functions->C_FindObjects(token->session, key, 1, &count);
	CK_RV finalResult = functions->C_FindObjectsFinal(token->session);
	if (result != CKR_OK) return result;
	if (count > 1) return CKR_FUNCTION_FAILED;

	// A successful search can have no matches until the user logs in.
	if (!count) *key = CK_INVALID_HANDLE;
	return finalResult;
}

BOOL cert_pkcs_test_hash(LPCSTR szCert, DWORD iHashRequest)
{
	if (!cert_hash_alg(NULL, iHashRequest, NULL, NULL)) return FALSE;

	pkcs_token token;
	PCCERT_CONTEXT cert = pkcs_open_certificate(szCert, &token);
	if (!cert) return FALSE;

	// Choose the signing mechanism for the certificate's public key.
	PCERT_PUBLIC_KEY_INFO info = &cert->pCertInfo->SubjectPublicKeyInfo;
	CK_MECHANISM_TYPE mechanism = 0;
	if (!strcmp(info->Algorithm.pszObjId, szOID_RSA_RSA))
		mechanism = CKM_RSA_PKCS;
	else if (!strcmp(info->Algorithm.pszObjId, szOID_ECC_PUBLIC_KEY))
		mechanism = CKM_ECDSA;

	DWORD bits = CertGetPublicKeyLength(X509_ASN_ENCODING, info);
	CertFreeCertificateContext(cert);

	// Query the selected slot before closing its session.
	CK_MECHANISM_INFO limits;
	CK_RV result = CKR_FUNCTION_NOT_SUPPORTED;
	if (mechanism && bits && token.functions->C_GetMechanismInfo)
		result = token.functions->C_GetMechanismInfo(token.slot, mechanism, &limits);
	token.functions->C_CloseSession(token.session);

	if (result != CKR_OK || !(limits.flags & CKF_SIGN)) return FALSE;
	if (limits.ulMinKeySize && bits < limits.ulMinKeySize) return FALSE;
	if (limits.ulMaxKeySize && bits > limits.ulMaxKeySize) return FALSE;
	return TRUE;
}

static CK_RV pkcs_login(pkcs_token *token, LPCSTR selector, CK_USER_TYPE user)
{
	CK_C_Login login = token->functions->C_Login;
	if (!login) return CKR_FUNCTION_NOT_SUPPORTED;

	// Only the token may request a PIN when it has a protected authentication path.
	CK_TOKEN_INFO info;
	BOOL protectedPath = token->functions->C_GetTokenInfo &&
		token->functions->C_GetTokenInfo(token->slot, &info) == CKR_OK &&
		(info.flags & CKF_PROTECTED_AUTHENTICATION_PATH);
	BOOL cached = FALSE;
	LPSTR pin = NULL;
	if (!protectedPath)
	{
		if (user == CKU_USER)
			pin = cert_pin(selector, FALSE, &cached);
		else
			pin = cert_prompt_pin(FALSE);
		if (!pin) return CKR_CANCEL;
	}

	// Retry only a rejected cached PIN, with fresh input from the user.
	CK_ULONG pinLength = pin ? strlen(pin) : 0;
	CK_RV result = login(token->session, user, (CK_UTF8CHAR_PTR)pin, pinLength);
	if (cached && result != CKR_OK && result != CKR_USER_ALREADY_LOGGED_IN)
	{
		cert_pin_clear(selector);
		if (result == CKR_PIN_INCORRECT || result == CKR_PIN_INVALID || result == CKR_PIN_LEN_RANGE)
		{
			SecureZeroMemory(pin, strlen(pin));
			free(pin);
			pin = cert_prompt_pin(FALSE);
			if (!pin) return CKR_CANCEL;
			result = login(token->session, user, (CK_UTF8CHAR_PTR)pin, strlen(pin));
		}
	}

	if (pin)
	{
		if (result == CKR_OK && user == CKU_USER)
			cert_cache_pin(selector, FALSE, pin);

		SecureZeroMemory(pin, strlen(pin));
		free(pin);
	}
	return result == CKR_USER_ALREADY_LOGGED_IN ? CKR_OK : result;
}

BYTE *cert_pkcs_sign(struct ssh2_userkey *userkey, LPCBYTE pDataToSign, int iDataToSignLen,
	int *iSigLen, LPCSTR sHashAlgName)
{
	if (!userkey || !userkey->key || !userkey->key->vt || !iSigLen) return NULL;
	*iSigLen = 0;

	// Choose the public key search attribute and signing mechanism together.
	CK_MECHANISM tSignMech = { 0 };
	LPBYTE pLookupValue = NULL, pModulus = NULL;
	BYTE pEncoded[4 + 2 * PKCS_MAX_ECDSA_COORDINATE_SIZE];
	CK_ULONG iLookupSize = 0;
	CK_ULONG signatureCapacity;
	CK_KEY_TYPE oType = 0;
	CK_ATTRIBUTE_TYPE oAttribute = 0;
	const cert_mldsa_params *mldsa = cert_mldsa_by_alg(userkey->key->vt);

	if (mldsa)
	{
		struct cert_mldsa_key *key = container_of(userkey->key, struct cert_mldsa_key, sshk);
		oType = CKK_ML_DSA;
		tSignMech.mechanism = CKM_ML_DSA;
		oAttribute = CKA_VALUE;
		iLookupSize = mldsa->public_len;
		signatureCapacity = mldsa->signature_len;
		pLookupValue = key->public_key->u;
	}
	else if (cert_keyalg_is_ecdsa(userkey->key->vt))
	{
		oType = CKK_EC;
		tSignMech.mechanism = CKM_ECDSA;
		oAttribute = CKA_EC_POINT;
		struct ecdsa_key *ec = container_of(userkey->key, struct ecdsa_key, sshk);

		// Encode the affine point as the DER octet string used by CKA_EC_POINT.
		size_t iKeySize = ec->curve->fieldBytes;
		BYTE pPoint[1 + 2 * PKCS_MAX_ECDSA_COORDINATE_SIZE] = { 0x04 };
		if (iKeySize > PKCS_MAX_ECDSA_COORDINATE_SIZE) return NULL;
		signatureCapacity = 2 * iKeySize;
		mp_int *x, *y;
		ecc_weierstrass_get_affine(ec->publicKey, &x, &y);
		for (size_t i = 0; i < iKeySize; i++)
		{
			pPoint[iKeySize - i] = mp_get_byte(x, i);
			pPoint[2 * iKeySize - i] = mp_get_byte(y, i);
		}
		mp_free(x);
		mp_free(y);

		CRYPT_DATA_BLOB tPoint = { (DWORD)(1 + 2 * iKeySize), pPoint };
		iLookupSize = sizeof(pEncoded);
		if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_OCTET_STRING, &tPoint,
			0, NULL, pEncoded, &iLookupSize)) return NULL;
		pLookupValue = pEncoded;
	}

	// rsa
	else if (cert_keyalg_is_rsa(userkey->key->vt))
	{
		oType = CKK_RSA;
		tSignMech.mechanism = CKM_RSA_PKCS;
		oAttribute = CKA_MODULUS;
		struct RSAKey * rsa = container_of(userkey->key, struct RSAKey, sshk);
		iLookupSize = rsa->bytes;
		signatureCapacity = rsa->bytes;
		pModulus = malloc(iLookupSize);
		if (!pModulus) return NULL;
		for (int i = 0; i < iLookupSize; i++)
		{
			pModulus[iLookupSize - i - 1] = mp_get_byte(rsa->modulus, i);
		}
		pLookupValue = pModulus;
	}
	else
	{
		return NULL;
	}

	// Match the public key only on the slot containing the selected certificate.
	pkcs_token token;
	PCCERT_CONTEXT cert = pkcs_open_certificate(userkey->comment, &token);
	if (!cert)
	{
		free(pModulus);
		return NULL;
	}
	CertFreeCertificateContext(cert);
	CK_FUNCTION_LIST_PTR pFunctionList = token.functions;
	CK_SESSION_HANDLE hSession = token.session;

	// Prefer the public key's ID, falling back to the certificate's ID.
	CK_OBJECT_HANDLE hPublicKey;
	CK_ATTRIBUTE lookup = { oAttribute, pLookupValue, iLookupSize };
	CK_ATTRIBUTE id = { CKA_ID, NULL, 0 };
	CK_RV iResult = pkcs_find_key(&token, CKO_PUBLIC_KEY, oType, lookup, &hPublicKey);
	if (iResult == CKR_OK && hPublicKey != CK_INVALID_HANDLE)
		id.pValue = pkcs_get_attribute_value(&token, hPublicKey, CKA_ID, &id.ulValueLen);
	free(pModulus);

	if (!id.pValue)
		id.pValue = pkcs_get_attribute_value(&token, token.certificate, CKA_ID, &id.ulValueLen);
	if (!id.pValue)
	{
		pFunctionList->C_CloseSession(hSession);
		return NULL;
	}

	// Tokens may hide private objects or explicitly require login before a search.
	CK_OBJECT_HANDLE hPrivateKey = CK_INVALID_HANDLE;
	iResult = pkcs_find_key(&token, CKO_PRIVATE_KEY, oType, id, &hPrivateKey);
	BOOL loginForSearch = iResult == CKR_USER_NOT_LOGGED_IN ||
		(iResult == CKR_OK && hPrivateKey == CK_INVALID_HANDLE);
	if (loginForSearch)
	{
		iResult = pkcs_login(&token, userkey->comment, CKU_USER);
		if (iResult == CKR_OK)
			iResult = pkcs_find_key(&token, CKO_PRIVATE_KEY, oType, id, &hPrivateKey);
	}
	free(id.pValue);
	if (iResult != CKR_OK || hPrivateKey == CK_INVALID_HANDLE)
	{
		pFunctionList->C_CloseSession(hSession);
		return NULL;
	}

	// Detect keys which require a fresh login for every signature.
	CK_BBOOL bAlwaysAuthenticateValue = CK_FALSE;
	CK_ATTRIBUTE tAlwaysAuthenticate = {
		CKA_ALWAYS_AUTHENTICATE, &bAlwaysAuthenticateValue, sizeof(bAlwaysAuthenticateValue)
	};
	CK_RV attributeResult = pFunctionList->C_GetAttributeValue(hSession, hPrivateKey, &tAlwaysAuthenticate, 1);
	BOOL bAlwaysAuthenticate = attributeResult == CKR_OK &&
		tAlwaysAuthenticate.ulValueLen == sizeof(bAlwaysAuthenticateValue) &&
		bAlwaysAuthenticateValue == CK_TRUE;

	// CKM_ML_DSA signs the complete message and defaults to an empty context.
	DWORD inputLen = iDataToSignLen;
	CK_BYTE_PTR input = (CK_BYTE_PTR)pDataToSign;
	LPBYTE digest = NULL;
	if (!mldsa)
	{
		digest = cert_get_hash(sHashAlgName, pDataToSign, iDataToSignLen, &inputLen, TRUE);
		input = digest;
	}
	if (input == NULL)
	{
		pFunctionList->C_CloseSession(hSession);
		return NULL;
	}

	// A token may allow the key search but require login when signing starts.
	iResult = CKR_FUNCTION_NOT_SUPPORTED;
	if (pFunctionList->C_SignInit && pFunctionList->C_Sign)
		iResult = pFunctionList->C_SignInit(hSession, &tSignMech, hPrivateKey);
	if (iResult == CKR_USER_NOT_LOGGED_IN && !loginForSearch)
	{
		iResult = pkcs_login(&token, userkey->comment, CKU_USER);
		if (iResult == CKR_OK)
			iResult = pFunctionList->C_SignInit(hSession, &tSignMech, hPrivateKey);
	}

	// Per-signature authentication must follow a successful C_SignInit.
	if (iResult == CKR_OK && bAlwaysAuthenticate)
		iResult = pkcs_login(&token, userkey->comment, CKU_CONTEXT_SPECIFIC);

	// All supported mechanisms have a fixed signature capacity determined by the public key.
	CK_BYTE_PTR pSignature = NULL;
	CK_ULONG iSignatureLen = 0;
	if (iResult == CKR_OK)
	{
		iSignatureLen = signatureCapacity;
		pSignature = snewn(signatureCapacity, CK_BYTE);
		iResult = pFunctionList->C_Sign(hSession, input, inputLen, pSignature, &iSignatureLen);
	}

	if (iResult != CKR_OK || !iSignatureLen || iSignatureLen > signatureCapacity)
	{
		// Let the SSH client or agent report ML-DSA failures without opening a modal dialog.
		if (!mldsa && iResult != CKR_CANCEL)
		{
			LPCSTR szMessage = iResult == CKR_KEY_TYPE_INCONSISTENT ?
				"The PKCS library reported the selected certificate cannot be used to sign data." :
				"The PKCS library experienced an error attempting to perform a signing operation.";
			MessageBox(NULL, szMessage, "PuTTY PKCS Signing Problem", MB_OK | MB_ICONERROR);
		}
		sfree(pSignature);
		pSignature = NULL;
		iSignatureLen = 0;
	}

	// return the signature to the caller
	sfree(digest);
	*iSigLen = iSignatureLen;
	pFunctionList->C_CloseSession(hSession);
	return pSignature;
}

void cert_pkcs_load_cert(LPCSTR szCert, PCCERT_CONTEXT* ppCertCtx, HCERTSTORE* phStore)
{
	pkcs_token token;
	*ppCertCtx = pkcs_open_certificate(szCert, &token);
	if (!*ppCertCtx) return;

	// RFC 6187 intermediates may be available only on the selected token.
	*phStore = CertOpenStore(CERT_STORE_PROV_MEMORY, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
		0, CERT_STORE_CREATE_NEW_FLAG, NULL);
	if (*phStore)
	{
		CertAddCertificateContextToStore(*phStore, *ppCertCtx, CERT_STORE_ADD_REPLACE_EXISTING, NULL);
		pkcs_read_certificates(&token, NULL, *phStore, CERT_STORE_ADD_REPLACE_EXISTING);
	}
	token.functions->C_CloseSession(token.session);
}

static CK_FUNCTION_LIST_PTR cert_pkcs_load_library(LPCSTR szLibrary)
{
	typedef struct PROGRAM_ITEM
	{
		struct PROGRAM_ITEM * NextItem;
		LPCSTR Path;
		CK_FUNCTION_LIST_PTR FunctionList;
	} PROGRAM_ITEM;

	static PROGRAM_ITEM * LibraryList = NULL;

	// see if module was already loaded
	for (PROGRAM_ITEM * hCurItem = LibraryList; hCurItem != NULL; hCurItem = hCurItem->NextItem)
	{
		if (_stricmp(hCurItem->Path,szLibrary) == 0)
		{
			return hCurItem->FunctionList;
		}
	}

	// load the library and allow the loader to search the directory the dll is 
	// being loaded in and the system directory
	HMODULE hModule = LoadLibraryEx(szLibrary, 
		NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);

	// validate library was loaded
	if (hModule == NULL)
	{
		LPCSTR szMessage = "PuTTY could not load the selected PKCS library. " \
			"Either the file is corrupted or not appropriate for this version " \
			"of PuTTY. Remember 32-bit PuTTY can only load 32-bit PKCS libraries and " \
			"64-bit PuTTY can only load 64-bit PKCS libraries.";
		MessageBox(NULL, szMessage, "PuTTY Could Not Load Library", MB_OK | MB_ICONERROR);
		return NULL;
	}

	// load the master function list for the library
	CK_FUNCTION_LIST_PTR hFunctionList = NULL;
	CK_C_GetFunctionList C_GetFunctionList =
		(CK_C_GetFunctionList)GetProcAddress(hModule, "C_GetFunctionList");
	if (!C_GetFunctionList || C_GetFunctionList(&hFunctionList) != CKR_OK || !hFunctionList ||
		!hFunctionList->C_Initialize || !hFunctionList->C_GetSlotList || !hFunctionList->C_OpenSession ||
		!hFunctionList->C_CloseSession || !hFunctionList->C_FindObjectsInit || !hFunctionList->C_FindObjects ||
		!hFunctionList->C_FindObjectsFinal || !hFunctionList->C_GetAttributeValue)
	{
		// does not look like a valid PKCS library
		LPCSTR szMessage = "PuTTY was able to read the selected library file " \
			"but it does not appear to be a PKCS library.  It does not contain " \
			"the functions necessary to interface with PKCS.";
		MessageBox(NULL, szMessage, "PuTTY PKCS Library Problem", MB_OK | MB_ICONERROR);

		// error - cleanup and return
		FreeLibrary(hModule);
		return NULL;
	}

	// run the library initialization
	CK_LONG iLong = hFunctionList->C_Initialize(NULL_PTR);
	if (iLong != CKR_OK &&
		iLong != CKR_CRYPTOKI_ALREADY_INITIALIZED)
	{
		LPCSTR szMessage = "PuTTY could not initialize the selected PKCS library. " \
			"Usually this is the result of a buggy or misconfigured PKCS library.";
		MessageBox(NULL, szMessage, "PuTTY PKCS Library Problem", MB_OK | MB_ICONERROR);

		// error - cleanup and return
		if (hModule != NULL) FreeLibrary(hModule);
		return NULL;
	}

	// add the item to the linked list
	PROGRAM_ITEM *hItem = snew(PROGRAM_ITEM);
	hItem->Path = dupstr(szLibrary);
	hItem->FunctionList = hFunctionList;
	hItem->NextItem = LibraryList;
	LibraryList = hItem;
	return hItem->FunctionList;
}

HCERTSTORE cert_pkcs_get_cert_store()
{
	static char szSysDir[MAX_PATH + 1] = "\0";
	if (strlen(szSysDir) == 0 && GetSystemDirectory(szSysDir, _countof(szSysDir)) == 0)
	{
		return NULL;
	}

	char szFile[MAX_PATH + 1] = "\0";
	OPENFILENAME tFileNameInfo = { .lStructSize = sizeof(tFileNameInfo) };
	tFileNameInfo.hwndOwner = GetForegroundWindow();
	tFileNameInfo.lpstrFilter = "PKCS Library Files (*pkcs*.dll;*pks*.dll;*p11*.dll;*ykcs*.dll;gclib.dll)\0*pkcs*.dll;*pks*.dll;*p11*.dll;*ykcs*.dll;gclib.dll\0All Library Files (*.dll)\0*.dll\0\0";
	tFileNameInfo.lpstrTitle = "Please Select PKCS #11 Library File";
	tFileNameInfo.lpstrInitialDir = szSysDir;
	tFileNameInfo.Flags = OFN_FORCESHOWHIDDEN | OFN_FILEMUSTEXIST;
	tFileNameInfo.lpstrFile = szFile;
	tFileNameInfo.nMaxFile = _countof(szFile);
	tFileNameInfo.nFilterIndex = 1;
	if (GetOpenFileName(&tFileNameInfo) == 0) return NULL;

	CK_FUNCTION_LIST_PTR pFunctionList = cert_pkcs_load_library(tFileNameInfo.lpstrFile);
	if (pFunctionList == NULL) return NULL;

	// Query the complete token slot list.
	CK_ULONG iSlotCount = 0;
	CK_SLOT_ID* pSlotList = pkcs_get_slot_list(pFunctionList, &iSlotCount);
	if (pSlotList == NULL) return NULL;

	// create a memory store for this certificate
	HCERTSTORE hMemoryStore = CertOpenStore(CERT_STORE_PROV_MEMORY,
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
		0, CERT_STORE_CREATE_NEW_FLAG, NULL);
	if (hMemoryStore == NULL)
	{
		free(pSlotList);
		return NULL;
	}

	// Enumerate every slot, including tokens which require a read-write session.
	pkcs_token token = { pFunctionList, szFile };
	for (CK_ULONG iSlot = 0; iSlot < iSlotCount; iSlot++)
	{
		if (!pkcs_open_slot(&token, pSlotList[iSlot])) continue;
		pkcs_read_certificates(&token, NULL, hMemoryStore, CERT_STORE_ADD_ALWAYS);
		pFunctionList->C_CloseSession(token.session);
	}

	free(pSlotList);
	return hMemoryStore;
}

#endif // PUTTY_CAC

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

// functions used within the pkcs module
PCCERT_CONTEXT pkcs_get_cert_from_token(CK_FUNCTION_LIST_PTR FunctionList,
	CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject, LPCSTR szFile);
CK_FUNCTION_LIST_PTR cert_pkcs_load_library(LPCSTR szLibrary);
void * pkcs_get_attribute_value(CK_FUNCTION_LIST_PTR FunctionList, CK_SESSION_HANDLE hSession,
	CK_OBJECT_HANDLE hObject, CK_ATTRIBUTE_TYPE iAttribute, CK_ULONG_PTR iValueSize);
void pkcs_lookup_token_cert(CK_FUNCTION_LIST_PTR pFunctionList,
	LPCSTR szLibrary, LPCBYTE pbThumb,
	CK_SESSION_HANDLE_PTR phSession, CK_OBJECT_HANDLE_PTR phObject,
	CK_ATTRIBUTE aFindCriteria[], CK_ULONG iFindCriteria, BOOL bReturnFirst);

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

static BOOL pkcs_has_protected_authentication_path(CK_FUNCTION_LIST_PTR pFunctionList, CK_SESSION_HANDLE hSession)
{
	CK_SESSION_INFO tSessionInfo;
	CK_TOKEN_INFO tTokenInfo;
	return pFunctionList->C_GetSessionInfo(hSession, &tSessionInfo) == CKR_OK &&
		pFunctionList->C_GetTokenInfo(tSessionInfo.slotID, &tTokenInfo) == CKR_OK &&
		(tTokenInfo.flags & CKF_PROTECTED_AUTHENTICATION_PATH) != 0;
}

BOOL cert_pkcs_test_hash(LPCSTR szCert, DWORD iHashRequest)
{
	if (!cert_hash_alg(NULL, iHashRequest, NULL, NULL)) return FALSE;

	BYTE pbThumb[SHA1_BINARY_SIZE];
	LPCSTR szLibrary;
	if (!cert_parse_sha1_selector(szCert, IDEN_PKCS, '=', pbThumb, &szLibrary)) return FALSE;
	CK_FUNCTION_LIST_PTR pFunctionList = cert_pkcs_load_library(szLibrary);
	if (pFunctionList == NULL) return FALSE;

	CK_BBOOL bFalse = CK_FALSE, bTrue = CK_TRUE;
	CK_OBJECT_CLASS iObjectType = CKO_CERTIFICATE;
	CK_ATTRIBUTE aFindCriteria[] = {
		{ CKA_CLASS, &iObjectType, sizeof(iObjectType) },
		{ CKA_TOKEN, &bTrue, sizeof(bTrue) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) }
	};
	CK_SESSION_HANDLE hSession = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hObject = CK_INVALID_HANDLE;
	pkcs_lookup_token_cert(pFunctionList, szLibrary, pbThumb, &hSession, &hObject,
		aFindCriteria, _countof(aFindCriteria), FALSE);
	if (hSession == CK_INVALID_HANDLE || hObject == CK_INVALID_HANDLE)
	{
		if (hSession != CK_INVALID_HANDLE)
			pFunctionList->C_CloseSession(hSession);
		return FALSE;
	}

	PCCERT_CONTEXT pCertContext = pkcs_get_cert_from_token(pFunctionList, hSession, hObject, szLibrary);
	CK_SESSION_INFO tSessionInfo;
	CK_MECHANISM_TYPE iMechanism = 0;
	DWORD iKeyBits = 0;
	if (pCertContext != NULL)
	{
		LPCSTR sAlgorithm = pCertContext->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
		if (!strcmp(sAlgorithm, szOID_RSA_RSA)) iMechanism = CKM_RSA_PKCS;
		else if (!strcmp(sAlgorithm, szOID_ECC_PUBLIC_KEY))
			iMechanism = CKM_ECDSA;
		iKeyBits = CertGetPublicKeyLength(X509_ASN_ENCODING, &pCertContext->pCertInfo->SubjectPublicKeyInfo);
	}

	CK_MECHANISM_INFO tMechanismInfo;
	BOOL bSupported = iMechanism != 0 && pFunctionList->C_GetSessionInfo(hSession, &tSessionInfo) == CKR_OK &&
		pFunctionList->C_GetMechanismInfo(tSessionInfo.slotID, iMechanism, &tMechanismInfo) == CKR_OK &&
		(tMechanismInfo.flags & CKF_SIGN) != 0 && iKeyBits != 0 &&
		(tMechanismInfo.ulMinKeySize == 0 || iKeyBits >= tMechanismInfo.ulMinKeySize) &&
		(tMechanismInfo.ulMaxKeySize == 0 || iKeyBits <= tMechanismInfo.ulMaxKeySize);
	if (pCertContext != NULL) CertFreeCertificateContext(pCertContext);
	pFunctionList->C_CloseSession(hSession);
	return bSupported;
}

BYTE * cert_pkcs_sign(struct ssh2_userkey * userkey, LPCBYTE pDataToSign, int iDataToSignLen, int * iSigLen, LPCSTR sHashAlgName)
{
	if (userkey == NULL || userkey->key == NULL || userkey->key->vt == NULL || iSigLen == NULL)
	{
		return NULL;
	}
	*iSigLen = 0;

	// get the library to load from based on comment
	BYTE pbThumb[SHA1_BINARY_SIZE];
	LPCSTR szLibrary;
	if (!cert_parse_sha1_selector(userkey->comment, IDEN_PKCS, '=', pbThumb, &szLibrary))
		return NULL;
	CK_FUNCTION_LIST_PTR pFunctionList = cert_pkcs_load_library(szLibrary);
	if (pFunctionList == NULL) return NULL;

	// Match the token public key to the selected certificate.
	LPBYTE pLookupValue = NULL, pModulus = NULL;
	BYTE pEncoded[4 + 2 * PKCS_MAX_ECDSA_COORDINATE_SIZE];
	CK_ULONG iLookupSize = 0;
	CK_KEY_TYPE oType = 0;
	CK_ATTRIBUTE_TYPE oAttribute = 0;
	const cert_mldsa_params *mldsa = cert_mldsa_by_alg(userkey->key->vt);

	if (mldsa)
	{
		struct cert_mldsa_key *key = container_of(userkey->key, struct cert_mldsa_key, sshk);
		oType = CKK_ML_DSA;
		oAttribute = CKA_VALUE;
		iLookupSize = mldsa->public_len;
		pLookupValue = key->public_key->u;
	}
	else if (cert_keyalg_is_ecdsa(userkey->key->vt))
	{
		oType = CKK_EC;
		oAttribute = CKA_EC_POINT;
		struct ecdsa_key *ec = container_of(userkey->key, struct ecdsa_key, sshk);

		// Encode the affine point as the DER octet string used by CKA_EC_POINT.
		size_t iKeySize = ec->curve->fieldBytes;
		BYTE pPoint[1 + 2 * PKCS_MAX_ECDSA_COORDINATE_SIZE] = { 0x04 };
		if (iKeySize > PKCS_MAX_ECDSA_COORDINATE_SIZE) return NULL;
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
		oAttribute = CKA_MODULUS;
		struct RSAKey * rsa = container_of(userkey->key, struct RSAKey, sshk);
		iLookupSize = rsa->bytes;
		pLookupValue = pModulus = malloc(iLookupSize);
		if (pLookupValue == NULL) return NULL;
		for (int i = 0; i < iLookupSize; i++)
		{
			pLookupValue[iLookupSize - i - 1] = mp_get_byte(rsa->modulus, i);
		}
	}
	else
	{
		return NULL;
	}

	// setup the find structure to identify the public key on the token
	CK_OBJECT_CLASS iPublicType = CKO_PUBLIC_KEY;
	CK_ATTRIBUTE aFindPubCriteria[] = {
		{ CKA_CLASS,     &iPublicType,  sizeof(CK_OBJECT_CLASS) },
		{ oAttribute,    pLookupValue,  iLookupSize },
		{ CKA_KEY_TYPE,  &oType,        sizeof(CK_KEY_TYPE) }
	};

	// get a handle to the session of the token and the public key object
	CK_SESSION_HANDLE hSession = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hPublicKey = CK_INVALID_HANDLE;
	pkcs_lookup_token_cert(pFunctionList, szLibrary, pbThumb, &hSession,
		&hPublicKey, aFindPubCriteria, _countof(aFindPubCriteria), TRUE);

	// cleanup the modulus since we no longer need it
	free(pModulus);

	// check for error
	if (hSession == CK_INVALID_HANDLE || hPublicKey == CK_INVALID_HANDLE)
	{
		// when public key entry does not exist,
		// we try to locate key id by certificate's id
		CK_BBOOL bFalse = CK_FALSE;
		CK_BBOOL bTrue = CK_TRUE;
		CK_OBJECT_CLASS iObjectType = CKO_CERTIFICATE;
		CK_ATTRIBUTE aFindCriteria[] = {
			{ CKA_CLASS,    &iObjectType, sizeof(CK_OBJECT_CLASS) },
			{ CKA_TOKEN,    &bTrue,       sizeof(CK_BBOOL) },
			{ CKA_PRIVATE,  &bFalse,      sizeof(CK_BBOOL) }
		};
		pkcs_lookup_token_cert(pFunctionList, szLibrary, pbThumb,
			&hSession, &hPublicKey,
			aFindCriteria, _countof(aFindCriteria), FALSE);
		if (hSession == CK_INVALID_HANDLE || hPublicKey == CK_INVALID_HANDLE)
		{
			// error
			if (hSession != CK_INVALID_HANDLE) pFunctionList->C_CloseSession(hSession);
			return NULL;
		}
	} 
	// fetch the id of the public key so we can find 
	// the corresponding private key id
	CK_ULONG iSize = 0;
	LPBYTE pSharedKeyId = pkcs_get_attribute_value(pFunctionList,
		hSession, hPublicKey, CKA_ID, &iSize);

	// check for error
	if (pSharedKeyId == NULL)
	{
		// error
		pFunctionList->C_CloseSession(hSession);
		return NULL;
	}

	// setup the find structure to identify the private key on the token
	CK_OBJECT_CLASS iPrivateType = CKO_PRIVATE_KEY;
	CK_ATTRIBUTE aFindPrivateCriteria[] = {
		{ CKA_CLASS,    &iPrivateType,	sizeof(CK_OBJECT_CLASS) },
		{ CKA_ID,		pSharedKeyId,	iSize },
		{ CKA_KEY_TYPE, &oType, sizeof(oType) },
	};
	CK_ULONG privateCriteriaCount = mldsa ? _countof(aFindPrivateCriteria) : 2;

	// attempt to lookup the private key without logging in
	CK_OBJECT_HANDLE hPrivateKey;
	CK_ULONG iCertListSize = 0;
	if (pFunctionList->C_FindObjectsInit(hSession, aFindPrivateCriteria, privateCriteriaCount) != CKR_OK ||
		pFunctionList->C_FindObjects(hSession, &hPrivateKey, 1, &iCertListSize) != CKR_OK ||
		pFunctionList->C_FindObjectsFinal(hSession) != CKR_OK)
	{
		// error
		free(pSharedKeyId);
		pFunctionList->C_CloseSession(hSession);
		return NULL;
	}
	BOOL bProtectedAuthentication = pkcs_has_protected_authentication_path(pFunctionList, hSession);

	// Authenticate through the token's protected path or a software PIN.
	if (iCertListSize == 0)
	{
		BOOL bCached = FALSE;
		LPSTR szPin = bProtectedAuthentication ? NULL : cert_pin(userkey->comment, FALSE, &bCached);
		if (!bProtectedAuthentication && szPin == NULL)
		{
			// error
			free(pSharedKeyId);
			pFunctionList->C_CloseSession(hSession);
			return NULL;
		}

		// login to the card to unlock the private key
		CK_RV iLoginResult = pFunctionList->C_Login(hSession, CKU_USER, (CK_UTF8CHAR_PTR)szPin,
			szPin != NULL ? strlen(szPin) : 0);
		if (bCached && iLoginResult != CKR_OK && iLoginResult != CKR_USER_ALREADY_LOGGED_IN)
		{
			cert_pin_clear(userkey->comment);
			if (iLoginResult == CKR_PIN_INCORRECT || iLoginResult == CKR_PIN_INVALID ||
				iLoginResult == CKR_PIN_LEN_RANGE)
			{
				SecureZeroMemory(szPin, strlen(szPin));
				free(szPin);
				szPin = cert_prompt_pin(FALSE);
				iLoginResult = szPin != NULL ? pFunctionList->C_Login(hSession, CKU_USER,
					(CK_UTF8CHAR_PTR)szPin, strlen(szPin)) : CKR_CANCEL;
			}
		}
		if (iLoginResult != CKR_OK && iLoginResult != CKR_USER_ALREADY_LOGGED_IN)
		{
			// error
			if (szPin != NULL) SecureZeroMemory(szPin, strlen(szPin));
			free(szPin);
			free(pSharedKeyId);
			pFunctionList->C_CloseSession(hSession);
			return NULL;
		}

		// add to pin cache if enabled
		if (szPin != NULL && cert_cache_enabled(CERT_QUERY))
		{
			cert_cache_pin(userkey->comment, FALSE, szPin);
		}

		// cleanup creds
		if (szPin != NULL) SecureZeroMemory(szPin, strlen(szPin));
		free(szPin);

		// attempt to lookup the private key
		iCertListSize = 0;
		if (pFunctionList->C_FindObjectsInit(hSession, aFindPrivateCriteria, privateCriteriaCount) != CKR_OK ||
			pFunctionList->C_FindObjects(hSession, &hPrivateKey, 1, &iCertListSize) != CKR_OK ||
			pFunctionList->C_FindObjectsFinal(hSession) != CKR_OK)
		{
			// error
			free(pSharedKeyId);
			pFunctionList->C_CloseSession(hSession);
			return NULL;
		}

		// check for error
		if (iCertListSize == 0)
		{
			// error
			free(pSharedKeyId);
			pFunctionList->C_CloseSession(hSession);
			return NULL;
		}
	}

	// no longer need the shared key identifier
	free(pSharedKeyId);

	// Detect keys which require a fresh login for every signature.
	CK_BBOOL bAlwaysAuthenticateValue = CK_FALSE;
	CK_ATTRIBUTE tAlwaysAuthenticate = {
		CKA_ALWAYS_AUTHENTICATE, &bAlwaysAuthenticateValue, sizeof(bAlwaysAuthenticateValue)
	};
	BOOL bAlwaysAuthenticate = pFunctionList->C_GetAttributeValue(
		hSession, hPrivateKey, &tAlwaysAuthenticate, 1) == CKR_OK &&
		tAlwaysAuthenticate.ulValueLen == sizeof(bAlwaysAuthenticateValue) && bAlwaysAuthenticateValue == CK_TRUE;

	// CKM_ML_DSA signs the complete message and defaults to an empty context.
	DWORD inputLen = iDataToSignLen;
	LPBYTE digest = mldsa ? NULL : cert_get_hash(sHashAlgName, pDataToSign, iDataToSignLen, &inputLen, TRUE);
	CK_BYTE_PTR input = mldsa ? (CK_BYTE_PTR)pDataToSign : digest;
	if (input == NULL)
	{
		pFunctionList->C_CloseSession(hSession);
		return NULL;
	}

	CK_MECHANISM tSignMech = { 0 };
	tSignMech.mechanism = mldsa ? CKM_ML_DSA : oType == CKK_RSA ? CKM_RSA_PKCS : CKM_ECDSA;

	// Sign with the token's private key.
	CK_BYTE_PTR pSignature = NULL;
	CK_ULONG iSignatureLen = 0;
	CK_RV iResult = CKR_OK;

	iResult = pFunctionList->C_SignInit(hSession, &tSignMech, hPrivateKey);
	if (iResult == CKR_OK && bAlwaysAuthenticate)
	{
		// Use the token's protected path or request fresh per-signature consent.
		if (bProtectedAuthentication)
		{
			iResult = pFunctionList->C_Login(hSession, CKU_CONTEXT_SPECIFIC, NULL_PTR, 0);
		}
		else
		{
			LPSTR szPin = cert_prompt_pin(FALSE);
			if (szPin == NULL)
			{
				iResult = CKR_CANCEL;
			}
			else
			{
				iResult = pFunctionList->C_Login(hSession, CKU_CONTEXT_SPECIFIC, (CK_UTF8CHAR_PTR)szPin, strlen(szPin));
				SecureZeroMemory(szPin, strlen(szPin));
				free(szPin);
			}
		}
		if (iResult == CKR_USER_ALREADY_LOGGED_IN) iResult = CKR_OK;
	}

	if (iResult != CKR_OK ||
		(iResult = pFunctionList->C_Sign(hSession, input, inputLen, NULL, &iSignatureLen)) != CKR_OK ||
		(mldsa && iSignatureLen != mldsa->signature_len) ||
		(iResult = pFunctionList->C_Sign(hSession, input, inputLen,
			pSignature = snewn(iSignatureLen, CK_BYTE), &iSignatureLen)) != CKR_OK)
	{
		// Let the SSH client or agent report ML-DSA failures without opening a modal dialog.
		if (!mldsa)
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

static void pkcs_add_token_certs(CK_FUNCTION_LIST_PTR pFunctionList, CK_SESSION_HANDLE hSession,
	LPCSTR szLibrary, HCERTSTORE hStore, DWORD iDisposition)
{
	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_OBJECT_CLASS iObjectType = CKO_CERTIFICATE;
	CK_ATTRIBUTE aFindCriteria[] = {
		{ CKA_CLASS, &iObjectType, sizeof(iObjectType) },
		{ CKA_TOKEN, &bTrue, sizeof(bTrue) },
		{ CKA_PRIVATE, &bFalse, sizeof(bFalse) }
	};
	if (pFunctionList->C_FindObjectsInit(hSession, aFindCriteria, _countof(aFindCriteria)) != CKR_OK) return;

	// Enumerate every certificate batch in the slot.
	for (;;)
	{
		CK_OBJECT_HANDLE aCertList[16];
		CK_ULONG iCertListSize = 0;
		if (pFunctionList->C_FindObjects(hSession, aCertList, _countof(aCertList), &iCertListSize) != CKR_OK ||
			iCertListSize == 0)
		{
			break;
		}

		for (CK_ULONG iCert = 0; iCert < iCertListSize; iCert++)
		{
			PCCERT_CONTEXT pCertContext = pkcs_get_cert_from_token(
				pFunctionList, hSession, aCertList[iCert], szLibrary);
			if (pCertContext == NULL) continue;
			CertAddCertificateContextToStore(hStore, pCertContext, iDisposition, NULL);
			CertFreeCertificateContext(pCertContext);
		}
	}
	pFunctionList->C_FindObjectsFinal(hSession);
}

void cert_pkcs_load_cert(LPCSTR szCert, PCCERT_CONTEXT* ppCertCtx, HCERTSTORE* phStore)
{
	BYTE pbThumb[SHA1_BINARY_SIZE];
	LPCSTR szLibrary;
	if (!cert_parse_sha1_selector(szCert, IDEN_PKCS, '=', pbThumb, &szLibrary))
		return;

	CK_FUNCTION_LIST_PTR pFunctionList = cert_pkcs_load_library(szLibrary);
	if (pFunctionList == NULL) return;

	CK_BBOOL bFalse = CK_FALSE;
	CK_BBOOL bTrue = CK_TRUE;
	CK_OBJECT_CLASS iObjectType = CKO_CERTIFICATE;
	CK_ATTRIBUTE aFindCriteria[] = {
		{ CKA_CLASS,    &iObjectType, sizeof(CK_OBJECT_CLASS) },
		{ CKA_TOKEN,    &bTrue,       sizeof(CK_BBOOL) },
		{ CKA_PRIVATE,  &bFalse,      sizeof(CK_BBOOL) }
	};

	CK_SESSION_HANDLE hSession = CK_INVALID_HANDLE;
	CK_OBJECT_HANDLE hObject = CK_INVALID_HANDLE;
	pkcs_lookup_token_cert(pFunctionList, szLibrary, pbThumb,
		&hSession, &hObject,
		aFindCriteria, _countof(aFindCriteria), FALSE);
	if (hSession == CK_INVALID_HANDLE || hObject == CK_INVALID_HANDLE)
	{
		if (hSession != CK_INVALID_HANDLE)
			pFunctionList->C_CloseSession(hSession);
		return;
	}

	// lookup the cert in the token
	*phStore = NULL;
	*ppCertCtx = pkcs_get_cert_from_token(
		pFunctionList, hSession, hObject, szLibrary);

	/*
	 * Keep every certificate from the selected token available to the Windows
	 * chain engine. RFC 6187 requires all non-root intermediates, and PKCS #11
	 * token certificates are not necessarily installed in a Windows store.
	 */
	if (*ppCertCtx != NULL)
	{
		HCERTSTORE hMemoryStore = CertOpenStore(
			CERT_STORE_PROV_MEMORY,
			X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
			0, CERT_STORE_CREATE_NEW_FLAG, NULL);
		if (hMemoryStore != NULL)
		{
			CertAddCertificateContextToStore(
				hMemoryStore, *ppCertCtx, CERT_STORE_ADD_REPLACE_EXISTING,
				NULL);

			pkcs_add_token_certs(pFunctionList, hSession, szLibrary, hMemoryStore, CERT_STORE_ADD_REPLACE_EXISTING);

			*phStore = hMemoryStore;
		}
	}

	// cleanup
	if (hSession != CK_INVALID_HANDLE) pFunctionList->C_CloseSession(hSession);
}

CK_FUNCTION_LIST_PTR cert_pkcs_load_library(LPCSTR szLibrary)
{
	typedef struct PROGRAM_ITEM
	{
		struct PROGRAM_ITEM * NextItem;
		LPCSTR Path;
		HMODULE Library;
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
	if (C_GetFunctionList == NULL || C_GetFunctionList(&hFunctionList) != CKR_OK)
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
	PROGRAM_ITEM * hItem = (PROGRAM_ITEM *)calloc(1, sizeof(struct PROGRAM_ITEM));
	hItem->Path = _strdup(szLibrary);
	hItem->Library = hModule;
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

	// enumerate all slot counts
	for (CK_ULONG iSlot = 0; iSlot < iSlotCount; iSlot++)
	{
		// open the session - first try read-only and then read-write
		CK_SESSION_HANDLE hSession;
		if (pFunctionList->C_OpenSession(pSlotList[iSlot],
				CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSession) != CKR_OK &&
			pFunctionList->C_OpenSession(pSlotList[iSlot],
				CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) != CKR_OK)
		{
			continue;
		}

		pkcs_add_token_certs(pFunctionList, hSession, tFileNameInfo.lpstrFile, hMemoryStore, CERT_STORE_ADD_ALWAYS);

		// cleanup 
		pFunctionList->C_CloseSession(hSession);
	}

	free(pSlotList);
	return hMemoryStore;
}

void * pkcs_get_attribute_value(CK_FUNCTION_LIST_PTR FunctionList, CK_SESSION_HANDLE hSession,
	CK_OBJECT_HANDLE hObject, CK_ATTRIBUTE_TYPE iAttribute, CK_ULONG_PTR iValueSize)
{
	// attributes to query from the certificate
	CK_ATTRIBUTE aAttribute = { iAttribute, NULL_PTR, 0 };

	// query to see the sizes of the requested attributes
	if (FunctionList->C_GetAttributeValue(hSession, hObject, &aAttribute, 1) != CKR_OK)
	{
		// error
		return NULL;
	}
	if (aAttribute.ulValueLen == CK_UNAVAILABLE_INFORMATION ||
		aAttribute.ulValueLen == 0 ||
		aAttribute.ulValueLen > (CK_ULONG)SIZE_MAX)
	{
		return NULL;
	}

	// allocate memory for the requested attributes
	aAttribute.pValue = malloc(aAttribute.ulValueLen);

	// query to see the sizes of the requested attributes
	if (FunctionList->C_GetAttributeValue(hSession, hObject, &aAttribute, 1) != CKR_OK)
	{
		// free memory for the requested attributes
		free(aAttribute.pValue);

		// error
		return NULL;
	}

	// set returned size if requested
	if (iValueSize != NULL)
	{
		*iValueSize = aAttribute.ulValueLen;
	}

	return aAttribute.pValue;
}

PCCERT_CONTEXT pkcs_get_cert_from_token(CK_FUNCTION_LIST_PTR FunctionList,
	CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject, LPCSTR szFile)
{
	// query value from string
	CK_ULONG iValue = 0;
	void * pValue = pkcs_get_attribute_value(FunctionList, hSession, hObject, CKA_VALUE, &iValue);

	// query to see the sizes of the requested attributes
	if (pValue == NULL)
	{
		// error
		return NULL;
	}

	// create a certificate context from this token
	PCCERT_CONTEXT pCertObject = CertCreateCertificateContext(
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, pValue, iValue);
	if (pCertObject == NULL)
	{
		free(pValue);
		return NULL;
	}
	
	// store the pkcs library as an attribute on the certificate
	int iFileNameChars = MultiByteToWideChar(
		CP_ACP, 0, szFile, -1, NULL, 0);
	LPWSTR sFileNameWide = iFileNameChars > 0 ?
		malloc((size_t)iFileNameChars * sizeof(WCHAR)) : NULL;
	if (sFileNameWide == NULL || MultiByteToWideChar(
		CP_ACP, 0, szFile, -1, sFileNameWide, iFileNameChars) == 0)
	{
		CertFreeCertificateContext(pCertObject);
		pCertObject = NULL;
	}
	else
	{
		CRYPT_DATA_BLOB tFileName = {
			(DWORD)((size_t)iFileNameChars * sizeof(WCHAR)),
			(PBYTE)sFileNameWide
		};
		if (!CertSetCertificateContextProperty(pCertObject, CERT_PVK_FILE_PROP_ID, 0, &tFileName))
		{
			CertFreeCertificateContext(pCertObject);
			pCertObject = NULL;
		}
	}
	free(sFileNameWide);

	// cleanup and return
	free(pValue);
	return pCertObject;
}

void pkcs_lookup_token_cert(CK_FUNCTION_LIST_PTR pFunctionList,
	LPCSTR szLibrary, LPCBYTE pbThumb,
	CK_SESSION_HANDLE_PTR phSession, CK_OBJECT_HANDLE_PTR phObject,
	CK_ATTRIBUTE aFindCriteria[], CK_ULONG iFindCriteria, BOOL bReturnFirst)
{
	if (pFunctionList == NULL || szLibrary == NULL || pbThumb == NULL ||
		phSession == NULL || phObject == NULL)
	{
		return;
	}

	// Set default return values before any operation that can fail.
	*phSession = CK_INVALID_HANDLE;
	*phObject = CK_INVALID_HANDLE;

	// Query the complete token slot list.
	CK_ULONG iSlotCount = 0;
	CK_SLOT_ID* pSlotList = pkcs_get_slot_list(pFunctionList, &iSlotCount);
	if (pSlotList == NULL) return;

	// Search every matching object batch in every token slot.
	for (CK_ULONG iSlot = 0; iSlot < iSlotCount; iSlot++)
	{
		CK_SESSION_HANDLE hSession;
		if (pFunctionList->C_OpenSession(pSlotList[iSlot],
				CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR, &hSession) != CKR_OK &&
			pFunctionList->C_OpenSession(pSlotList[iSlot],
				CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL_PTR, NULL_PTR, &hSession) != CKR_OK)
		{
			continue;
		}

		if (pFunctionList->C_FindObjectsInit(hSession, aFindCriteria, iFindCriteria) != CKR_OK)
		{
			pFunctionList->C_CloseSession(hSession);
			continue;
		}

		CK_OBJECT_HANDLE hFoundObject = CK_INVALID_HANDLE;
		BOOL bSearchFailed = FALSE;
		for (;;)
		{
			CK_OBJECT_HANDLE aCertList[32];
			CK_ULONG iCertListSize = 0;
			if (pFunctionList->C_FindObjects(hSession, aCertList, _countof(aCertList), &iCertListSize) != CKR_OK)
			{
				bSearchFailed = TRUE;
				break;
			}
			if (iCertListSize == 0) break;
			if (bReturnFirst)
			{
				hFoundObject = aCertList[0];
				break;
			}

			for (CK_ULONG iCert = 0; iCert < iCertListSize; iCert++)
			{
				PCCERT_CONTEXT pCertContext = pkcs_get_cert_from_token(pFunctionList, hSession, aCertList[iCert], szLibrary);
				if (pCertContext == NULL) continue;
				BOOL bCertFound = cert_context_matches_sha1(pCertContext, pbThumb);
				CertFreeCertificateContext(pCertContext);
				if (bCertFound)
				{
					hFoundObject = aCertList[iCert];
					break;
				}
			}
			if (hFoundObject != CK_INVALID_HANDLE) break;
		}

		if (pFunctionList->C_FindObjectsFinal(hSession) == CKR_OK && !bSearchFailed && hFoundObject != CK_INVALID_HANDLE)
		{
			*phSession = hSession;
			*phObject = hFoundObject;
			free(pSlotList);
			return;
		}

		pFunctionList->C_CloseSession(hSession);
	}

	free(pSlotList);
}

#endif // PUTTY_CAC

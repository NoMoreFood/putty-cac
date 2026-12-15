#ifdef PUTTY_CAC

#include "putty.h"

#include <windows.h>
#include <wincrypt.h>
#include <cryptuiapi.h>
#include <wincred.h>

#define DEFINE_VARIABLES
#include "cert_common.h"
#undef DEFINE_VARIABLES

#include "cert_pkcs.h"
#include "cert_capi.h"
#include "cert_fido.h"

#ifndef PUTTY_REG_POS
#define PUTTY_REG_POS "Software\\SimonTatham\\PuTTY"
#endif

static HWND g_cert_parent_hwnd = NULL;

VOID cert_set_parent_hwnd(HWND hWnd)
{
	g_cert_parent_hwnd = hWnd;
}

HWND cert_get_parent_hwnd(VOID)
{
	if (g_cert_parent_hwnd != NULL && IsWindow(g_cert_parent_hwnd))
		return g_cert_parent_hwnd;
	return NULL;
}

VOID cert_set_busy_cursor(HWND hWnd, BOOL bBusy)
{
	HCURSOR hCursor = LoadCursor(NULL, bBusy ? IDC_WAIT : IDC_ARROW);
	SetClassLongPtr(hWnd, GCLP_HCURSOR, (LONG_PTR)hCursor);
	SetCursor(hCursor);
}

VOID cert_reverse_array(LPBYTE pb, DWORD cb)
{
	if (cb < 2) return;
	for (DWORD i = 0, j = cb - 1; i < cb / 2; i++, j--)
	{
		BYTE b = pb[i];
		pb[i] = pb[j];
		pb[j] = b;
	}
}

static BOOL cert_parse_sha1_thumbprint(LPCSTR szThumb, LPBYTE pbThumb)
{
	if (szThumb == NULL || pbThumb == NULL) return FALSE;

	/*
	 * Validate the fixed-width text before passing an explicit length to
	 * CryptStringToBinary. This also prevents a short string from making that
	 * API read beyond its terminating null.
	 */
	for (size_t i = 0; i < SHA1_HEX_SIZE; i++)
	{
		CHAR ch = szThumb[i];
		if (!((ch >= '0' && ch <= '9') ||
			(ch >= 'a' && ch <= 'f') ||
			(ch >= 'A' && ch <= 'F')))
		{
			return FALSE;
		}
	}

	DWORD cbThumb = SHA1_BINARY_SIZE;
	return CryptStringToBinaryA(szThumb, SHA1_HEX_SIZE,
		CRYPT_STRING_HEXRAW, pbThumb, &cbThumb, NULL, NULL) &&
		cbThumb == SHA1_BINARY_SIZE;
}

BOOL cert_parse_sha1_selector(LPCSTR szSelector, LPCSTR szPrefix,
	CHAR chSeparator, LPBYTE pbThumb, LPCSTR* pszPayload)
{
	if (szSelector == NULL || szPrefix == NULL || pbThumb == NULL)
		return FALSE;

	size_t iPrefixLen = strlen(szPrefix);
	if (_strnicmp(szSelector, szPrefix, iPrefixLen) != 0)
		return FALSE;

	LPCSTR szThumb = szSelector + iPrefixLen;
	if (!cert_parse_sha1_thumbprint(szThumb, pbThumb) ||
		szThumb[SHA1_HEX_SIZE] != chSeparator)
	{
		return FALSE;
	}

	if (chSeparator != '\0')
	{
		LPCSTR szPayload = &szThumb[SHA1_HEX_SIZE + 1];
		if (*szPayload == '\0') return FALSE;
		if (pszPayload != NULL) *pszPayload = szPayload;
	}
	else if (pszPayload != NULL)
	{
		*pszPayload = NULL;
	}

	return TRUE;
}

BOOL cert_context_matches_sha1(PCCERT_CONTEXT pCertContext,
	LPCBYTE pbThumb)
{
	if (pCertContext == NULL || pbThumb == NULL) return FALSE;

	BYTE pbContextThumb[SHA1_BINARY_SIZE];
	DWORD cbContextThumb = sizeof(pbContextThumb);
	return CertGetCertificateContextProperty(pCertContext, CERT_HASH_PROP_ID,
		pbContextThumb, &cbContextThumb) &&
		cbContextThumb == SHA1_BINARY_SIZE &&
		memcmp(pbThumb, pbContextThumb, SHA1_BINARY_SIZE) == 0;
}

static BOOL cert_read_string_property(PCCERT_CONTEXT cert, DWORD property, WCHAR *text, DWORD bytes)
{
	// Provider selectors require a nonempty, null-terminated UTF-16 string.
	if (!CertGetCertificateContextProperty(cert, property, text, &bytes))
		return FALSE;
	if (bytes < 2 * sizeof(WCHAR) || bytes % sizeof(WCHAR) != 0)
		return FALSE;

	DWORD length = bytes / sizeof(WCHAR);
	return text[0] != L'\0' && text[length - 1] == L'\0';
}

LPSTR cert_get_cert_thumbprint(LPCSTR szIden, PCCERT_CONTEXT pCertContext)
{
	// sanity check
	if (szIden == NULL || pCertContext == NULL) return NULL;

	// FIDO selectors carry a UTF-8 application name instead of a certificate hash.
	if (cert_is_fidopath(szIden))
	{
		WCHAR app[FIDO_MAX_APPID_LEN];
		if (!cert_read_string_property(pCertContext, CERT_FRIENDLY_NAME_PROP_ID, app, sizeof(app)))
			return NULL;

		char *name = encode_wide_string_as_utf8(app);
		char *selector = dupcat(IDEN_FIDO, name);
		sfree(name);
		return selector;
	}

	// CAPI and PKCS selectors identify the certificate by its SHA-1 thumbprint.
	BYTE thumb[SHA1_BINARY_SIZE];
	DWORD size = sizeof(thumb);
	if (!CertGetCertificateContextProperty(pCertContext, CERT_HASH_PROP_ID, thumb, &size) ||
		size != sizeof(thumb))
		return NULL;

	char hex[SHA1_HEX_SIZE + 1];
	DWORD chars = _countof(hex);
	if (!CryptBinaryToStringA(thumb, size, CRYPT_STRING_HEXRAW | CRYPT_STRING_NOCRLF, hex, &chars))
		return NULL;

	if (cert_is_capipath(szIden)) return dupcat(IDEN_CAPI, hex);
	if (!cert_is_pkcspath(szIden)) return NULL;

	// Retrieve the PKCS library stored with the certificate.
	WCHAR path[MAX_PATH + 1];
	if (!cert_read_string_property(pCertContext, CERT_PVK_FILE_PROP_ID, path, sizeof(path)))
		return NULL;

	char *library = dup_wc_to_mb(CP_ACP, path, "");
	char *selector = dupcat(IDEN_PKCS, hex, "=", library);
	sfree(library);
	return selector;
}

PCCERT_CONTEXT cert_select_certificate(LPCSTR szIden, BOOL bAutoSelect, LPCWSTR sCustomPrompt)
{
	HCERTSTORE hCertStore = NULL;

	if (cert_is_capipath(szIden))
	{
		hCertStore = cert_capi_get_cert_store();
	}
	else if (cert_is_pkcspath(szIden))
	{
		hCertStore = cert_pkcs_get_cert_store();
	}
	else if (cert_is_fidopath(szIden))
	{
		hCertStore = cert_fido_get_cert_store();
	}

	// return if store could not be loaded
	if (hCertStore == NULL) return NULL;

	// create a memory store so we can proactively filter certificates
	HCERTSTORE hMemoryStore = CertOpenStore(CERT_STORE_PROV_MEMORY,
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
		0, CERT_STORE_CREATE_NEW_FLAG, NULL);

	if (!hMemoryStore) {
		CertCloseStore(hCertStore, 0);
		return NULL;
	}

	// enumerate all certs
	PCCERT_CONTEXT pCertContext = NULL;
	int iCertCount = 0;
	while ((pCertContext = CertEnumCertificatesInStore(hCertStore, pCertContext)) != NULL)
	{
		// ignore invalid certs based on settings
		if (!cert_check_valid(szIden, pCertContext)) continue;

		if (CertAddCertificateContextToStore(hMemoryStore, pCertContext, CERT_STORE_ADD_ALWAYS, NULL))
			iCertCount++;
	}

	// close original store as we no longer need it
	CertCloseStore(hCertStore, 0);

	// select certificate from store
	if (iCertCount == 1 && bAutoSelect)
	{
		// auto select if only single certificate specified
		pCertContext = CertFindCertificateInStore(hMemoryStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_ANY, NULL, NULL);
	}
	else
	{
		// display the certificate selection dialog
		pCertContext = CryptUIDlgSelectCertificateFromStore(hMemoryStore, GetForegroundWindow(),
			L"PuTTY: Select Certificate Or Key",
			sCustomPrompt != NULL ? sCustomPrompt : (
				L"Please select the certificate or key identifier that you would like " \
				L"to use for authentication to the remote system. For FIDO keys, PuTTY has " \
				L"generated a dynamic certificate to represent the key within PuTTY."),
			CRYPTUI_SELECT_LOCATION_COLUMN, 0, NULL);
	}

	// The selected context retains its reference to the memory store.
	CertCloseStore(hMemoryStore, 0);
	return pCertContext;
}

LPSTR cert_prompt(LPCSTR szIden, BOOL bAutoSelect, LPCWSTR sCustomPrompt)
{
	PCCERT_CONTEXT cert = cert_select_certificate(szIden, bAutoSelect, sCustomPrompt);
	if (!cert) return NULL;
	LPSTR selector = cert_get_cert_thumbprint(szIden, cert);
	CertFreeCertificateContext(cert);
	return selector;
}

BOOL cert_load_cert(LPCSTR szCert, PCERT_CONTEXT* ppCertContext, HCERTSTORE* phCertStore)
{
	if (szCert == NULL || ppCertContext == NULL || phCertStore == NULL)
	{
		return FALSE;
	}

	*ppCertContext = NULL;
	*phCertStore = NULL;

	if (cert_is_capipath(szCert))
	{
		cert_capi_load_cert(szCert, ppCertContext, phCertStore);
	}
	else if (cert_is_pkcspath(szCert))
	{
		cert_pkcs_load_cert(szCert, ppCertContext, phCertStore);
	}
	else if (cert_is_fidopath(szCert))
	{
		cert_fido_load_cert(szCert, ppCertContext, phCertStore);
	}

	// sanity check
	return (*ppCertContext != NULL);
}

BOOL cert_confirm_signing(LPCSTR sFingerPrint, LPCSTR sComment,
	BOOL bProviderBacked)
{
	HWND hWndOwner = GetForegroundWindow();
	if (hWndOwner == NULL || !IsWindow(hWndOwner))
		hWndOwner = cert_get_parent_hwnd();
	if (hWndOwner == NULL || !IsWindow(hWndOwner))
		hWndOwner = GetActiveWindow();
	if (hWndOwner != NULL && IsWindow(hWndOwner))
		cert_set_parent_hwnd(hWndOwner);

	// prompt if usage prompting is enabled
	if (!cert_auth_prompting(CERT_QUERY)) return TRUE;

	// prompt user
	BOOL bIsCert = bProviderBacked && cert_is_certpath(sComment);
	LPSTR sDescription = bIsCert ? cert_subject_string(sComment) :
		dupstr(sComment != NULL ? sComment : "");
	if (sDescription == NULL)
	{
		/* The token or certificate may have disappeared since it was listed. */
		sDescription = dupstr(sComment != NULL ? sComment : "");
		bIsCert = FALSE;
	}
	LPSTR sMessage = dupprintf("%s\r\n\r\n%s: %s\r\n%s: %s\r\n\r\n %s",
		"An application is attempting to authenticate using a certificate or key with the following details:",
		bIsCert ? "Subject" : "Comment", sDescription,
		"Fingerprint", sFingerPrint != NULL ? sFingerPrint : "",
		"Would you like to permit this signing operation?");

	int codepage = bIsCert && cert_is_fidopath(sComment) ? CP_UTF8 : CP_ACP;
	WCHAR *message = dup_mb_to_wc(codepage, sMessage);
	int iResponse = MessageBoxW(hWndOwner, message, L"Certificate & Key Usage Confirmation - Pageant",
		MB_SYSTEMMODAL | MB_ICONQUESTION | MB_YESNO);
	sfree(message);
	sfree(sMessage);
	sfree(sDescription);

	// return true if user allowed
	return (iResponse == IDYES);
}

void cert_copy_to_clipboard(HWND hwnd, const wchar_t *text)
{
	size_t size = (wcslen(text) + 1) * sizeof(wchar_t);
	HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, size);
	if (!mem) return;
	void *copy = GlobalLock(mem);
	if (copy) {
		memcpy(copy, text, size);
		GlobalUnlock(mem);
		if (OpenClipboard(hwnd)) {
			if (EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, mem))
				mem = NULL; /* The clipboard owns the allocation. */
			CloseClipboard();
		}
	}
	if (mem) GlobalFree(mem);
}

LPSTR cert_subject_name(PCCERT_CONTEXT cert, BOOL reverse)
{
	DWORD format = CERT_X500_NAME_STR | (reverse ? CERT_NAME_STR_REVERSE_FLAG : 0);
	PCERT_NAME_BLOB subject = &cert->pCertInfo->Subject;
	DWORD size = CertNameToStrA(X509_ASN_ENCODING, subject, format, NULL, 0);
	if (!size) return NULL;

	char *name = snewn(size, char);
	if (CertNameToStrA(X509_ASN_ENCODING, subject, format, name, size) != size)
	{
		sfree(name);
		return NULL;
	}
	return name;
}

LPSTR cert_subject_string(LPCSTR szCert)
{
	// sanity check
	if (szCert == NULL || !cert_is_certpath(szCert))
	{
		return NULL;
	}

	// for fido, just return the appid from the comment
	if (cert_is_fidopath(szCert))
	{
		return dupstr(&szCert[IDEN_FIDO_SIZE]);
	}

	// load certificate context
	PCERT_CONTEXT pCertContext = NULL;
	HCERTSTORE hCertStore = NULL;
	if (cert_load_cert(szCert, &pCertContext, &hCertStore) == FALSE) return NULL;

	LPSTR szName = cert_subject_name(pCertContext, TRUE);
	CertFreeCertificateContext(pCertContext);
	if (hCertStore) CertCloseStore(hCertStore, 0);
	return szName;
}

VOID cert_display_cert(LPCSTR szCert, HWND hWnd)
{
	// load certificate context
	PCERT_CONTEXT pCertContext = NULL;
	HCERTSTORE hCertStore = NULL;
	if (cert_load_cert(szCert, &pCertContext, &hCertStore) == FALSE) return;

	// display cert ui
	CryptUIDlgViewContext(CERT_STORE_CERTIFICATE_CONTEXT,
		pCertContext, hWnd, L"PuTTY Certificate Display", 0, NULL);

	// cleanup
	CertFreeCertificateContext(pCertContext);
	if (hCertStore) CertCloseStore(hCertStore, 0);
}

BOOL cert_check_x509_usage(PCCERT_CONTEXT pCertContext, PBOOL pbFoundSmartCardLogon)
{
	if (pbFoundSmartCardLogon != NULL) *pbFoundSmartCardLogon = FALSE;
	if (pCertContext == NULL || pCertContext->pCertInfo == NULL) return FALSE;

	// Require digitalSignature when KeyUsage is present.
	PCERT_EXTENSION pKeyUsage = CertFindExtension(szOID_KEY_USAGE, pCertContext->pCertInfo->cExtension,
		pCertContext->pCertInfo->rgExtension);
	if (pKeyUsage != NULL)
	{
		BYTE tUsageInfo[2] = { 0, 0 };
		if (!CertGetIntendedKeyUsage(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, pCertContext->pCertInfo,
			tUsageInfo, sizeof(tUsageInfo)) || (tUsageInfo[0] & CERT_DIGITAL_SIGNATURE_KEY_USAGE) == 0)
		{
			return FALSE;
		}
	}

	// Preserve CAC compatibility while rejecting unrelated EKUs.
	PCERT_EXTENSION pEnhancedKeyUsage = CertFindExtension(szOID_ENHANCED_KEY_USAGE,
		pCertContext->pCertInfo->cExtension, pCertContext->pCertInfo->rgExtension);
	if (pEnhancedKeyUsage != NULL)
	{
		PCERT_ENHKEY_USAGE pUsage = NULL;
		DWORD iUsageSize = 0;
		if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, X509_ENHANCED_KEY_USAGE,
			pEnhancedKeyUsage->Value.pbData, pEnhancedKeyUsage->Value.cbData, CRYPT_DECODE_ALLOC_FLAG,
			NULL, &pUsage, &iUsageSize))
		{
			return FALSE;
		}

		BOOL bFoundClientAuth = FALSE;
		BOOL bFoundSmartCardLogon = FALSE;
		for (DWORD iUsage = 0; iUsage < pUsage->cUsageIdentifier; iUsage++)
		{
			LPCSTR sUsage = pUsage->rgpszUsageIdentifier[iUsage];
			bFoundClientAuth |= !strcmp(sUsage, szOID_PKIX_KP_CLIENT_AUTH) ||
				!strcmp(sUsage, szOID_PKIX_KP_SECURE_SHELL_CLIENT);
			bFoundSmartCardLogon |= !strcmp(sUsage, szOID_KP_SMARTCARD_LOGON);
		}
		LocalFree(pUsage);
		if (!bFoundClientAuth && !bFoundSmartCardLogon) return FALSE;
		if (pbFoundSmartCardLogon != NULL) *pbFoundSmartCardLogon = bFoundSmartCardLogon;
	}

	return TRUE;
}

BOOL cert_check_valid(LPCSTR szIden, PCCERT_CONTEXT pCertContext)
{
	// if user has enabled hidden option, just allow the certificate
	if (cert_allow_any_cert(CERT_QUERY))
	{
		return TRUE;
	}

	// since they are automatically generated consider all fido valid
	if (cert_is_fidopath(szIden))
	{
		return TRUE;
	}

	BOOL bFoundSmartCardLogon = FALSE;
	if (!cert_check_x509_usage(pCertContext, &bFoundSmartCardLogon))
		return FALSE;

	// Ignore configured subject fragments in the certificate's original name order.
	BOOL subjectExcluded = FALSE;
	char *ignoredName = get_reg_sz_simple(HKEY_CURRENT_USER, PUTTY_REG_POS, "IgnoreCertName");
	if (ignoredName && *ignoredName)
	{
		char *subject = cert_subject_name(pCertContext, FALSE);
		if (subject)
		{
			_strupr(subject);
			_strupr(ignoredName);
			subjectExcluded = strstr(subject, ignoredName) != NULL;
			sfree(subject);
		}
	}
	sfree(ignoredName);
	if (subjectExcluded) return FALSE;

	// Apply the remaining selection filters before building a trust chain.
	if (cert_smartcard_certs_only(CERT_QUERY) && !bFoundSmartCardLogon)
		return FALSE;

	BOOL checkTime = cert_ignore_expired_certs(CERT_QUERY);
	if (checkTime && CertVerifyTimeValidity(NULL, pCertContext->pCertInfo) != 0)
		return FALSE;

	// build and validate certificate chain
	if (cert_trusted_certs_only(CERT_QUERY))
	{
		// attempt to chain the chain
		CERT_CHAIN_PARA tChainParams = { .cbSize = sizeof(tChainParams) };
		PCCERT_CHAIN_CONTEXT pChainContext = NULL;
		BOOL bChainResult = CertGetCertificateChain(NULL, pCertContext, NULL, NULL, &tChainParams,
			CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, NULL, &pChainContext);
		if (bChainResult == false) return FALSE;

		// consider trusted if error was account offline crls
		DWORD dwIgnoredErrors = CERT_TRUST_IS_OFFLINE_REVOCATION | CERT_TRUST_REVOCATION_STATUS_UNKNOWN;
		if (!checkTime)
		{
			// tolerate chain time errors only when not filtering expired certs
			dwIgnoredErrors |= CERT_TRUST_IS_NOT_TIME_VALID | CERT_TRUST_IS_NOT_TIME_NESTED;
		}
		BOOL bTrusted = (pChainContext->TrustStatus.dwErrorStatus & ~dwIgnoredErrors) == 0;
		CertFreeCertificateChain(pChainContext);
		if (!bTrusted) return FALSE;
	}

	return TRUE;
}

int cert_all_certs(LPSTR** pszCert)
{
	// Pair each store with the provider that interprets its certificate properties.
	const struct {
		LPCSTR provider;
		HCERTSTORE store;
	} sources[] = {
		{ IDEN_CAPI, cert_capi_get_cert_store() },
		{ IDEN_FIDO, cert_fido_get_cert_store() }
	};

	// Find certificates matching our criteria.
	size_t count = 0, capacity = 0;
	for (size_t i = 0; i < _countof(sources); i++)
	{
		HCERTSTORE store = sources[i].store;
		if (!store) continue;

		PCCERT_CONTEXT cert = NULL;
		while ((cert = CertEnumCertificatesInStore(store, cert)) != NULL)
		{
			// Ignore invalid certificates based on settings.
			if (!cert_check_valid(sources[i].provider, cert)) continue;

			LPSTR selector = cert_get_cert_thumbprint(sources[i].provider, cert);
			if (!selector) continue;

			sgrowarray(*pszCert, capacity, count);
			(*pszCert)[count++] = selector;
		}
		CertCloseStore(store, 0);
	}

	return (int)count;
}

PVOID cert_prompt_pin(BOOL bWide)
{
	CREDUI_INFOW tCredInfo = { .cbSize = sizeof(tCredInfo) };
	tCredInfo.pszCaptionText = L"PuTTY Authentication";
	tCredInfo.pszMessageText = L"Please Enter Your Smart Card Credentials";
	tCredInfo.hwndParent = GetDesktopWindow();
	WCHAR szUserName[CREDUI_MAX_USERNAME_LENGTH + 1] = L"<Using Smart Card>";
	WCHAR szPassword[CREDUI_MAX_PASSWORD_LENGTH + 1] = L"";
	if (CredUIPromptForCredentialsW(&tCredInfo, L"Smart Card", NULL, 0, szUserName, _countof(szUserName),
		szPassword, _countof(szPassword), NULL,
		CREDUI_FLAGS_GENERIC_CREDENTIALS | CREDUI_FLAGS_KEEP_USERNAME) != ERROR_SUCCESS)
	{
		SecureZeroMemory(szPassword, sizeof(szPassword));
		return NULL;
	}

	PVOID szReturn = NULL;
	if (bWide)
	{
		szReturn = _wcsdup(szPassword);
	}
	else
	{
		int iPasswordUtf8 = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, szPassword, -1, NULL, 0, NULL, NULL);
		LPSTR szPasswordUtf8 = iPasswordUtf8 > 0 ? malloc(iPasswordUtf8) : NULL;
		if (szPasswordUtf8 != NULL &&
			WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, szPassword, -1,
				szPasswordUtf8, iPasswordUtf8, NULL, NULL) == iPasswordUtf8)
		{
			szReturn = szPasswordUtf8;
			szPasswordUtf8 = NULL;
		}
		if (szPasswordUtf8 != NULL)
		{
			SecureZeroMemory(szPasswordUtf8, iPasswordUtf8);
			free(szPasswordUtf8);
		}
	}

	SecureZeroMemory(szPassword, sizeof(szPassword));
	return szReturn;
}

typedef struct CACHE_ITEM
{
	struct CACHE_ITEM* NextItem;
	LPSTR szCert;
	VOID* szPin;
	DWORD iLength;
	BOOL bWide;
}
CACHE_ITEM;

static CACHE_ITEM* PinCacheList = NULL;

VOID cert_pin_clear(LPCSTR szCert)
{
	CACHE_ITEM** ppItem = &PinCacheList;
	while (*ppItem != NULL)
	{
		CACHE_ITEM* hItem = *ppItem;
		if (szCert != NULL && strcmp(hItem->szCert, szCert) != 0)
		{
			ppItem = &hItem->NextItem;
			continue;
		}
		*ppItem = hItem->NextItem;
		if (hItem->szPin) SecureZeroMemory(hItem->szPin, hItem->iLength);
		sfree(hItem->szPin);
		sfree(hItem->szCert);
		sfree(hItem);
	}
}

PVOID cert_pin(LPCSTR szCert, BOOL bWide, PBOOL pbCached)
{
	if (pbCached != NULL) *pbCached = FALSE;
	if (!cert_cache_enabled(CERT_QUERY)) return cert_prompt_pin(bWide);

	// attempt to locate the item in the pin cache
	for (CACHE_ITEM* hCurItem = PinCacheList; hCurItem != NULL; hCurItem = hCurItem->NextItem)
	{
		if (strcmp(hCurItem->szCert, szCert) == 0 && hCurItem->bWide == bWide)
		{
			if (!hCurItem->szPin) return NULL;  // The provider handles its own PIN prompt.
			// Provider callers release returned PINs with free.
			VOID* pEncrypted = malloc(hCurItem->iLength);
			if (pEncrypted == NULL) return NULL;
			memcpy(pEncrypted, hCurItem->szPin, hCurItem->iLength);
			if (CryptUnprotectMemory(pEncrypted, hCurItem->iLength, CRYPTPROTECTMEMORY_SAME_PROCESS))
			{
				if (pbCached != NULL) *pbCached = TRUE;
				return pEncrypted;
			}
			SecureZeroMemory(pEncrypted, hCurItem->iLength);
			free(pEncrypted);
			cert_pin_clear(szCert);
			break;
		}
	}

	return cert_prompt_pin(bWide);
}

void cert_cache_pin(LPCSTR szCert, BOOL bWide, const void *szPin)
{
	if (!cert_cache_enabled(CERT_QUERY)) return;
	cert_pin_clear(szCert);
	VOID *pEncrypted = NULL;
	DWORD iCryptLength = 0;
	if (szPin) {
		const DWORD iLength = ((bWide) ? sizeof(WCHAR) : sizeof(CHAR)) *
			(1 + ((bWide) ? wcslen(szPin) : strlen(szPin)));
		iCryptLength = (iLength + CRYPTPROTECTMEMORY_BLOCK_SIZE - 1) & ~(CRYPTPROTECTMEMORY_BLOCK_SIZE - 1);
		pEncrypted = snewn(iCryptLength, BYTE);
		memset(pEncrypted, 0, iCryptLength);
		memcpy(pEncrypted, szPin, iLength);

		// encrypt memory
		if (!CryptProtectMemory(pEncrypted, iCryptLength, CRYPTPROTECTMEMORY_SAME_PROCESS))
		{
			SecureZeroMemory(pEncrypted, iCryptLength);
			sfree(pEncrypted);
			return;
		}
	}

	CACHE_ITEM* hItem = snew(CACHE_ITEM);
	hItem->szCert = dupstr(szCert);
	hItem->szPin = pEncrypted;
	hItem->iLength = iCryptLength;
	hItem->bWide = bWide;
	hItem->NextItem = PinCacheList;
	PinCacheList = hItem;
}

static BOOL cert_registry_setting(LPCSTR setting, CERT_SETCMD command)
{
	if (command == CERT_SET || command == CERT_UNSET)
	{
		DWORD enabled = command == CERT_SET;
		RegSetKeyValue(HKEY_CURRENT_USER, PUTTY_REG_POS, setting, REG_DWORD, &enabled, sizeof(enabled));
	}

	// Machine policy takes precedence over the user's preference.
	DWORD value = 0, size = sizeof(value);
	BOOL hasPolicy = RegGetValue(HKEY_LOCAL_MACHINE, PUTTY_REG_POS, setting,
		RRF_RT_REG_DWORD, NULL, &value, &size) == ERROR_SUCCESS;
	if (command == CERT_ENFORCED) return hasPolicy;
	if (hasPolicy) return value != 0;

	size = sizeof(value);
	return RegGetValue(HKEY_CURRENT_USER, PUTTY_REG_POS, setting,
		RRF_RT_REG_DWORD, NULL, &value, &size) == ERROR_SUCCESS && value != 0;
}

BOOL cert_trusted_certs_only(CERT_SETCMD iCommand)
{
	return cert_registry_setting("TrustedCertsOnly", iCommand);
}

BOOL cert_save_cert_list_enabled(CERT_SETCMD iCommand)
{
	BOOL enabled = cert_registry_setting("SaveCertListEnabled", iCommand);
	if (iCommand == CERT_UNSET && !enabled)
		RegDeleteKeyValueA(HKEY_CURRENT_USER, PUTTY_REG_POS, "SaveCertList");
	return enabled;
}

BOOL cert_cache_enabled(CERT_SETCMD iCommand)
{
	BOOL bEnabled = cert_registry_setting("ForcePinCaching", iCommand);
	if (iCommand != CERT_ENFORCED && !bEnabled) cert_pin_clear(NULL);
	return bEnabled;
}

BOOL cert_forget_pin_on_removal(CERT_SETCMD iCommand)
{
	return cert_registry_setting("ForgetPinOnRemoval", iCommand);
}

BOOL cert_auth_prompting(CERT_SETCMD iCommand)
{
	return cert_registry_setting("CertAuthPrompting", iCommand);
}

BOOL cert_smartcard_certs_only(CERT_SETCMD iCommand)
{
	return cert_registry_setting("SmartCardLogonCertsOnly", iCommand);
}

BOOL cert_ignore_expired_certs(CERT_SETCMD iCommand)
{
	return cert_registry_setting("IgnoreExpiredCerts", iCommand);
}

BOOL cert_allow_any_cert(CERT_SETCMD iCommand)
{
	return cert_registry_setting("AllowAnyCert", iCommand);
}

BOOL cert_auto_load_certs(CERT_SETCMD iCommand)
{
	return cert_registry_setting("AutoloadCerts", iCommand);
}

BOOL cert_auth_x509_enabled(CERT_SETCMD iCommand)
{
	return cert_registry_setting("AuthX509", iCommand);
}

BOOL cert_provider_keys_first(CERT_SETCMD iCommand)
{
	return cert_registry_setting("ProviderKeysFirst", iCommand);
}

DWORD cert_menu_flags(BOOL(*func)(CERT_SETCMD iCommand))
{
	DWORD flags = func(CERT_QUERY) ? MF_CHECKED : MF_UNCHECKED;
	flags |= func(CERT_ENFORCED) ? MF_GRAYED : MF_ENABLED;
	return flags;
}

BOOL cert_cmdline_parse(LPCSTR sCommand)
{
	static const struct {
		LPCSTR option;
		BOOL (*setting)(CERT_SETCMD);
	} options[] = {
		{ "-autoload", cert_auto_load_certs },
		{ "-savecertlist", cert_save_cert_list_enabled },
		{ "-forcepincache", cert_cache_enabled },
		{ "-forgetpinonremoval", cert_forget_pin_on_removal },
		{ "-certauthprompting", cert_auth_prompting },
		{ "-smartcardlogoncertsonly", cert_smartcard_certs_only },
		{ "-trustedcertsonly", cert_trusted_certs_only },
		{ "-ignoreexpiredcerts", cert_ignore_expired_certs },
		{ "-allowanycert", cert_allow_any_cert },
		{ "-x509", cert_auth_x509_enabled },
		{ "-providerkeysfirst", cert_provider_keys_first },
	};

	// Only an exact option or its "off" form changes persistent settings.
	for (size_t i = 0; i < _countof(options); i++)
	{
		if (!strstartswith(sCommand, options[i].option)) continue;

		LPCSTR suffix = sCommand + strlen(options[i].option);
		if (!*suffix)
			options[i].setting(CERT_SET);
		else if (!strcmp(suffix, "off"))
			options[i].setting(CERT_UNSET);
		else
			continue;
		return TRUE;
	}
	return FALSE;
}

#endif // PUTTY_CAC

#ifdef PUTTY_CAC

#define UMDF_USING_NTSTATUS
#include <ntstatus.h>

#include "putty.h"

#include <windows.h>
#include <wincrypt.h>

#include "marshal.h"
#include "ssh.h"
#include "mpint.h"
#include "ecc.h"

#include "cert_common.h"
#include "cert_pkcs.h"
#include "cert_capi.h"
#include "cert_fido.h"

static BOOL cert_keyalg_is_x509(const ssh_keyalg* vt)
{
	return vt != NULL && vt->ssh_id != NULL && strstartswith(vt->ssh_id, "x509v3-");
}

BOOL cert_keyalg_is_rsa(const ssh_keyalg* vt)
{
	return vt == &ssh_rsa || vt == &ssh_rsa_sha256 || vt == &ssh_rsa_sha512 ||
		vt == &ssh_x509v3_ssh_rsa || vt == &ssh_x509v3_rsa2048_sha256;
}

BOOL cert_keyalg_is_ecdsa(const ssh_keyalg* vt)
{
	return vt == &ssh_ecdsa_nistp256 || vt == &ssh_ecdsa_nistp384 ||
		vt == &ssh_ecdsa_nistp521 || vt == &ssh_x509v3_ecdsa_nistp256 ||
		vt == &ssh_x509v3_ecdsa_nistp384 || vt == &ssh_x509v3_ecdsa_nistp521 ||
		vt == &ssh_ecdsa_nistp256_sk || vt == &ssh_ecdsa_nistp384_sk ||
		vt == &ssh_ecdsa_nistp521_sk;
}

/*
 * A certificate selector can resolve to a different key between loads. Only
 * substitute vtables which operate on exactly the same allocation layout.
 * In particular, raw/X.509 and FIDO/non-FIDO keys are not interchangeable.
 */
static BOOL cert_keyalgs_compatible(const ssh_keyalg* actual_vt, const ssh_keyalg* requested_vt)
{
	if (actual_vt == requested_vt) return TRUE;
	if (actual_vt == NULL || requested_vt == NULL) return FALSE;

	return cert_keyalg_is_rsa(actual_vt) && cert_keyalg_is_rsa(requested_vt) &&
		cert_keyalg_is_x509(actual_vt) == cert_keyalg_is_x509(requested_vt);
}

static BOOL cert_der_read_tlv(LPCBYTE* ppData, LPCBYTE pEnd,
	BYTE* pTag, LPCBYTE* ppValue, size_t* piValueLen)
{
	LPCBYTE p = *ppData;
	if (p >= pEnd) return FALSE;
	*pTag = *p++;
	if (p >= pEnd) return FALSE;

	size_t iLen = *p++;
	if (iLen & 0x80)
	{
		unsigned iLenBytes = (unsigned)(iLen & 0x7F);
		if (iLenBytes < 1 || iLenBytes > 4 ||
			(size_t)(pEnd - p) < iLenBytes || *p == 0)
		{
			return FALSE;
		}

		iLen = 0;
		while (iLenBytes-- > 0) iLen = (iLen << 8) | *p++;
		if (iLen < 0x80) return FALSE;
	}

	if (iLen > (size_t)(pEnd - p)) return FALSE;
	*ppValue = p;
	*piValueLen = iLen;
	*ppData = p + iLen;
	return TRUE;
}

static BOOL cert_x509_subject_public_key(LPCBYTE pCert, size_t iCertLen,
	LPCBYTE* ppAlgorithm, size_t* piAlgorithmLen,
	LPCBYTE* ppPublicKey, size_t* piPublicKeyLen)
{
	if (pCert == NULL || ppAlgorithm == NULL || piAlgorithmLen == NULL ||
		ppPublicKey == NULL || piPublicKeyLen == NULL)
		return FALSE;

	LPCBYTE p = pCert, pEnd = pCert + iCertLen, pValue;
	size_t iValueLen;
	BYTE iTag;

	/* Certificate ::= SEQUENCE { tbsCertificate, ... } */
	if (!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) ||
		iTag != 0x30 || p != pEnd)
	{
		return FALSE;
	}
	LPCBYTE pOuter = pValue;
	LPCBYTE pOuterEnd = pValue + iValueLen;

	/* tbsCertificate ::= SEQUENCE { ... } */
	if (!cert_der_read_tlv(&pOuter, pOuterEnd, &iTag, &pValue, &iValueLen) ||
		iTag != 0x30)
	{
		return FALSE;
	}
	LPCBYTE pTbs = pValue;
	size_t iTbsLen = iValueLen;

	// Validate the complete certificate envelope before parsing the TBS body.
	LPCBYTE pSignatureValue;
	size_t iSignatureValueLen;
	if (!cert_der_read_tlv(&pOuter, pOuterEnd, &iTag, &pSignatureValue, &iSignatureValueLen) || iTag != 0x30 ||
		!cert_der_read_tlv(&pOuter, pOuterEnd, &iTag, &pSignatureValue, &iSignatureValueLen) || iTag != 0x03 ||
		iSignatureValueLen < 1 || pSignatureValue[0] > 7 || pOuter != pOuterEnd)
	{
		return FALSE;
	}

	p = pTbs;
	pEnd = pTbs + iTbsLen;

	// The version is optional for raw keys; the RFC 6187 blob parser requires v3.
	if (p < pEnd && *p == 0xA0)
	{
		if (!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen)) return FALSE;
		LPCBYTE pVersion = pValue;
		LPCBYTE pVersionEnd = pValue + iValueLen;
		if (!cert_der_read_tlv(&pVersion, pVersionEnd, &iTag, &pValue, &iValueLen) || iTag != 0x02 ||
			iValueLen != 1 || pValue[0] > 2 || pVersion != pVersionEnd)
		{
			return FALSE;
		}
	}

	// Skip the serial number and four fields preceding SPKI.
	if (!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) ||
		iTag != 0x02)
	{
		return FALSE;
	}
	for (int i = 0; i < 4; i++)
	{
		if (!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) ||
			iTag != 0x30)
		{
			return FALSE;
		}
	}
	if (!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) ||
		iTag != 0x30)
	{
		return FALSE;
	}

	/* SubjectPublicKeyInfo ::= SEQUENCE { algorithm, BIT STRING }. */
	p = pValue;
	pEnd = pValue + iValueLen;
	if (!cert_der_read_tlv(&p, pEnd, &iTag, ppAlgorithm, piAlgorithmLen) ||
		iTag != 0x30 ||
		!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) ||
		iTag != 0x03 || p != pEnd || iValueLen < 1 || pValue[0] != 0)
	{
		return FALSE;
	}

	*ppPublicKey = pValue + 1;
	*piPublicKeyLen = iValueLen - 1;
	return TRUE;
}

static BOOL cert_x509_algorithm_matches(
	LPCBYTE pAlgorithm, size_t iAlgorithmLen,
	LPCBYTE pKeyOid, size_t iKeyOidLen,
	BYTE iParameterTag, LPCBYTE pParameter, size_t iParameterLen)
{
	LPCBYTE p = pAlgorithm, pEnd = pAlgorithm + iAlgorithmLen, pValue;
	size_t iValueLen;
	BYTE iTag;
	return cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) &&
		iTag == 0x06 && iValueLen == iKeyOidLen &&
		memcmp(pValue, pKeyOid, iKeyOidLen) == 0 &&
		cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) &&
		iTag == iParameterTag && iValueLen == iParameterLen &&
		memcmp(pValue, pParameter, iParameterLen) == 0 && p == pEnd;
}

BOOL cert_x509_ecdsa_public_key(LPCSTR szKeyAlg,
	LPCBYTE pCert, size_t iCertLen,
	LPCBYTE* ppPublicKey, size_t* piPublicKeyLen)
{
	if (szKeyAlg == NULL) return FALSE;

	static const BYTE idEcPublicKey[] = {
		0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01
	};
	static const BYTE nistp256[] = {
		0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
	};
	static const BYTE nistp384[] = { 0x2B, 0x81, 0x04, 0x00, 0x22 };
	static const BYTE nistp521[] = { 0x2B, 0x81, 0x04, 0x00, 0x23 };

	LPCBYTE pCurveOid;
	size_t iCurveOidLen;
	if (!strcmp(szKeyAlg, "x509v3-ecdsa-sha2-nistp256"))
	{
		pCurveOid = nistp256;
		iCurveOidLen = sizeof(nistp256);
	}
	else if (!strcmp(szKeyAlg, "x509v3-ecdsa-sha2-nistp384"))
	{
		pCurveOid = nistp384;
		iCurveOidLen = sizeof(nistp384);
	}
	else if (!strcmp(szKeyAlg, "x509v3-ecdsa-sha2-nistp521"))
	{
		pCurveOid = nistp521;
		iCurveOidLen = sizeof(nistp521);
	}
	else
	{
		return FALSE;
	}

	LPCBYTE pAlgorithm;
	size_t iAlgorithmLen;
	return cert_x509_subject_public_key(
		pCert, iCertLen, &pAlgorithm, &iAlgorithmLen,
		ppPublicKey, piPublicKeyLen) &&
		cert_x509_algorithm_matches(
			pAlgorithm, iAlgorithmLen,
			idEcPublicKey, sizeof(idEcPublicKey),
			0x06, pCurveOid, iCurveOidLen);
}

static WeierstrassPoint *cert_decode_nist_point(const struct ec_curve *curve, LPCBYTE data, size_t len)
{
	const size_t bytes = curve->fieldBytes;
	if (len != 1 + 2 * bytes || data[0] != 0x04) return NULL;

	// Check the coordinate ranges before importing them into the curve's field.
	mp_int *x = mp_from_bytes_be(make_ptrlen(data + 1, bytes));
	mp_int *y = mp_from_bytes_be(make_ptrlen(data + 1 + bytes, bytes));
	WeierstrassPoint *point = NULL;
	if (!mp_cmp_hs(x, curve->p) && !mp_cmp_hs(y, curve->p))
		point = ecc_weierstrass_point_new(curve->w.wc, x, y);
	mp_free(x);
	mp_free(y);
	if (point && !ecc_weierstrass_point_valid(point))
	{
		ecc_weierstrass_point_free(point);
		return NULL;
	}
	return point;
}

static BOOL cert_der_positive_integer(LPCBYTE pValue, size_t iValueLen,
	LPCBYTE* ppInteger, size_t* piIntegerLen)
{
	if (iValueLen == 0 || (pValue[0] & 0x80) != 0) return FALSE;
	if (iValueLen > 1 && pValue[0] == 0)
	{
		if ((pValue[1] & 0x80) == 0) return FALSE;
		pValue++;
		iValueLen--;
	}
	if (iValueLen == 1 && pValue[0] == 0) return FALSE;
	*ppInteger = pValue;
	*piIntegerLen = iValueLen;
	return TRUE;
}

BOOL cert_decode_ecdsa_signature(LPCBYTE pDer, size_t iDerLen,
	size_t iPartLen, LPBYTE pSignature)
{
	if (pDer == NULL || iPartLen == 0 || iPartLen > SIZE_MAX / 2 ||
		pSignature == NULL)
	{
		return FALSE;
	}

	LPCBYTE p = pDer, pEnd = pDer + iDerLen, pValue;
	size_t iValueLen;
	BYTE iTag;
	if (!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) ||
		iTag != 0x30 || p != pEnd)
	{
		return FALSE;
	}

	p = pValue;
	pEnd = pValue + iValueLen;
	LPCBYTE pR, pS;
	size_t iRLen, iSLen;
	if (!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) ||
		iTag != 0x02 || !cert_der_positive_integer(
			pValue, iValueLen, &pR, &iRLen) ||
		!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) ||
		iTag != 0x02 || !cert_der_positive_integer(
			pValue, iValueLen, &pS, &iSLen) || p != pEnd ||
		iRLen > iPartLen || iSLen > iPartLen)
	{
		return FALSE;
	}

	memset(pSignature, 0, 2 * iPartLen);
	memcpy(pSignature + iPartLen - iRLen, pR, iRLen);
	memcpy(pSignature + 2 * iPartLen - iSLen, pS, iSLen);
	return TRUE;
}

BOOL cert_x509_rsa_public_key(LPCBYTE pCert, size_t iCertLen,
	LPCBYTE* ppModulus, size_t* piModulusLen,
	LPCBYTE* ppExponent, size_t* piExponentLen)
{
	if (ppModulus == NULL || piModulusLen == NULL || ppExponent == NULL || piExponentLen == NULL)
	{
		return FALSE;
	}

	static const BYTE rsaEncryption[] = {
		0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01
	};
	static const BYTE nullParameter[1] = { 0 };

	LPCBYTE p, pEnd, pValue, pAlgorithm;
	size_t iLen, iValueLen;
	BYTE iTag;
	if (!cert_x509_subject_public_key(
		pCert, iCertLen, &pAlgorithm, &iValueLen, &p, &iLen) ||
		!cert_x509_algorithm_matches(
			pAlgorithm, iValueLen,
			rsaEncryption, sizeof(rsaEncryption),
			0x05, nullParameter, 0))
	{
		return FALSE;
	}
	pEnd = p + iLen;
	if (!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) || iTag != 0x30 || p != pEnd)
	{
		return FALSE;
	}

	p = pValue;
	pEnd = pValue + iValueLen;
	if (!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) ||
		iTag != 0x02 || !cert_der_positive_integer(
			pValue, iValueLen, ppModulus, piModulusLen) ||
		!cert_der_read_tlv(&p, pEnd, &iTag, &pValue, &iValueLen) ||
		iTag != 0x02 || !cert_der_positive_integer(
			pValue, iValueLen, ppExponent, piExponentLen) || p != pEnd)
	{
		return FALSE;
	}

	return TRUE;
}

BOOL cert_parse_x509_public_blob(LPCSTR szKeyAlg,
	LPCBYTE pBlob, size_t iBlobLen,
	LPCBYTE* ppBody, size_t* piBodyLen,
	LPCBYTE* ppLeafCert, size_t* piLeafCertLen)
{
	if (szKeyAlg == NULL || pBlob == NULL || ppBody == NULL ||
		piBodyLen == NULL || ppLeafCert == NULL || piLeafCertLen == NULL)
	{
		return FALSE;
	}

	BinarySource src[1];
	BinarySource_BARE_INIT(src, pBlob, iBlobLen);
	if (!ptrlen_eq_string(get_string(src), szKeyAlg)) return FALSE;

	LPCBYTE pBody = get_ptr(src);
	size_t iBodyLen = get_avail(src);
	uint32_t iCertCount = get_uint32(src);
	if (iCertCount < 1 || iCertCount > get_avail(src) / 4)
		return FALSE;

	ptrlen leaf = { 0 };
	for (uint32_t i = 0; i < iCertCount && !get_err(src); i++)
	{
		ptrlen cert = get_string(src);
		if (get_err(src) || cert.len > MAXDWORD) return FALSE;

		PCCERT_CONTEXT pCertContext = CertCreateCertificateContext(X509_ASN_ENCODING, cert.ptr, (DWORD)cert.len);
		LPCBYTE pAlgorithm, pPublicKey;
		size_t iAlgorithmLen, iPublicKeyLen;
		BOOL bValid = pCertContext != NULL && (i != 0 ||
			(pCertContext->pCertInfo->dwVersion == CERT_V3 && cert_x509_subject_public_key(cert.ptr, cert.len,
				&pAlgorithm, &iAlgorithmLen, &pPublicKey, &iPublicKeyLen)));
		if (pCertContext != NULL) CertFreeCertificateContext(pCertContext);
		if (!bValid) return FALSE;
		if (i == 0) leaf = cert;
	}

	uint32_t iOcspCount = get_uint32(src);
	if (iOcspCount > iCertCount || iOcspCount > get_avail(src) / 4)
		return FALSE;
	for (uint32_t i = 0; i < iOcspCount && !get_err(src); i++)
	{
		ptrlen ocsp = get_string(src);
		if (get_err(src) || ocsp.len > MAXDWORD) return FALSE;
		POCSP_RESPONSE_INFO pOcspInfo = NULL;
		DWORD iOcspInfoLen = 0;
		LPCBYTE pOcsp = ocsp.ptr, pOcspEnd = pOcsp + ocsp.len, pValue;
		size_t iValueLen;
		BYTE iTag;
		if (!cert_der_read_tlv(&pOcsp, pOcspEnd, &iTag, &pValue, &iValueLen) || iTag != 0x30 ||
			pOcsp != pOcspEnd || !CryptDecodeObjectEx(X509_ASN_ENCODING, OCSP_RESPONSE, ocsp.ptr, (DWORD)ocsp.len,
				CRYPT_DECODE_ALLOC_FLAG, NULL, &pOcspInfo, &iOcspInfoLen))
		{
			return FALSE;
		}
		LocalFree(pOcspInfo);
	}

	if (get_err(src) || get_avail(src) != 0) return FALSE;
	*ppBody = pBody;
	*piBodyLen = iBodyLen;
	*ppLeafCert = leaf.ptr;
	*piLeafCertLen = leaf.len;
	return TRUE;
}

static BOOL cert_build_x509_public_blob_body(
	PCCERT_CONTEXT pCertContext, HCERTSTORE hCertStore,
	unsigned char** ppBlob, size_t* pBlobLen)
{
	*ppBlob = NULL;
	*pBlobLen = 0;
	strbuf* pBlob = strbuf_new();
	PCCERT_CHAIN_CONTEXT pChainContext = NULL;
	PCCERT_SIMPLE_CHAIN pSimpleChain = NULL;
	CERT_CHAIN_PARA tChainParams = { .cbSize = sizeof(tChainParams) };

	if (CertGetCertificateChain(NULL, pCertContext, NULL, hCertStore,
		&tChainParams, 0, NULL, &pChainContext) &&
		pChainContext != NULL && pChainContext->cChain > 0)
	{
		PCCERT_SIMPLE_CHAIN pCandidate = pChainContext->rgpChain[0];
		DWORD iInvalidChain = CERT_TRUST_IS_PARTIAL_CHAIN | CERT_TRUST_IS_CYCLIC |
			CERT_TRUST_IS_NOT_SIGNATURE_VALID | CERT_TRUST_INVALID_BASIC_CONSTRAINTS;
		if (pCandidate != NULL && pCandidate->cElement > 0 &&
			(pCandidate->TrustStatus.dwErrorStatus & iInvalidChain) == 0)
		{
			PCCERT_CONTEXT pFirst = pCandidate->rgpElement[0]->pCertContext;
			if (pFirst != NULL && pFirst->cbCertEncoded == pCertContext->cbCertEncoded &&
				memcmp(pFirst->pbCertEncoded, pCertContext->pbCertEncoded,
					pCertContext->cbCertEncoded) == 0)
			{
				pSimpleChain = pCandidate;
			}
		}
	}

	if (pSimpleChain != NULL)
	{
		DWORD iCertCount = pSimpleChain->cElement;
		PCERT_CHAIN_ELEMENT pLast = pSimpleChain->rgpElement[iCertCount - 1];
		if (iCertCount > 1 && (pLast->TrustStatus.dwInfoStatus & CERT_TRUST_IS_SELF_SIGNED) != 0)
		{
			/* RFC 6187 permits the self-signed root to be omitted. */
			iCertCount--;
		}

		put_uint32(pBlob, iCertCount);
		for (DWORD iCert = 0; iCert < iCertCount; iCert++)
		{
			PCCERT_CONTEXT pChainCert =
				pSimpleChain->rgpElement[iCert]->pCertContext;
			put_string(pBlob, pChainCert->pbCertEncoded,
				pChainCert->cbCertEncoded);
		}
	}
	else
	{
		if (pChainContext != NULL) CertFreeCertificateChain(pChainContext);
		strbuf_free(pBlob);
		return FALSE;
	}

	put_uint32(pBlob, 0); /* OCSP response count */
	if (pChainContext != NULL) CertFreeCertificateChain(pChainContext);

	*pBlobLen = pBlob->len;
	*ppBlob = (unsigned char*)strbuf_to_str(pBlob);
	return TRUE;
}

// FIPS 204, Table 2 lists ML-DSA public key and signature sizes in bytes.
enum { MLDSA87_PUBLIC = 2592, MLDSA87_SIG = 4627, P384_POINT = 97 };

// CNG reports the maximum signature size, including up to 104 bytes of DER for P-384.
static const cert_mldsa_params mldsa_sets[] = {
	{ "2.16.840.1.101.3.4.3.17", 1312, 2420, &ssh_mldsa_44, &ssh_x509v3_mldsa_44 },
	{ "2.16.840.1.101.3.4.3.18", 1952, 3309, &ssh_mldsa_65, &ssh_x509v3_mldsa_65 },
	{ "2.16.840.1.101.3.4.3.19", MLDSA87_PUBLIC, MLDSA87_SIG, &ssh_mldsa_87, &ssh_x509v3_mldsa_87 },
	{ "1.3.6.1.5.5.7.6.49", MLDSA87_PUBLIC + P384_POINT, MLDSA87_SIG + 104, &ssh_mldsa87_p384, NULL },
};

const cert_mldsa_params *cert_mldsa_by_alg(const ssh_keyalg *alg)
{
	if (!alg) return NULL;
	for (size_t i = 0; i < lenof(mldsa_sets); i++)
	{
		const cert_mldsa_params *set = &mldsa_sets[i];
		if (alg == set->raw || alg == set->x509) return set;
	}
	return NULL;
}

const cert_mldsa_params *cert_mldsa_by_name(LPCSTR name)
{
	return cert_mldsa_by_alg(find_pubkey_alg(name));
}

static bool mldsa87_p384_point_valid(LPCBYTE data)
{
	const struct ec_curve *curve;
	const ssh_keyalg *alg;
	if (!ec_nist_alg_and_curve_by_bits(384, &curve, &alg)) return false;
	WeierstrassPoint *point = cert_decode_nist_point(curve, data, P384_POINT);
	if (!point) return false;
	ecc_weierstrass_point_free(point);
	return true;
}

static const cert_mldsa_params *mldsa_cert_params(PCCERT_CONTEXT cert)
{
	// RFC 9881 identifies the parameter set in the OID. Parameters must be absent.
	const CERT_PUBLIC_KEY_INFO *info = &cert->pCertInfo->SubjectPublicKeyInfo;
	if (info->Algorithm.Parameters.cbData || info->PublicKey.cUnusedBits) return NULL;

	for (size_t i = 0; i < lenof(mldsa_sets); i++)
	{
		const cert_mldsa_params *set = &mldsa_sets[i];
		if (strcmp(info->Algorithm.pszObjId, set->oid) || info->PublicKey.cbData != set->public_len)
			continue;
		if (set->raw == &ssh_mldsa87_p384 && !mldsa87_p384_point_valid(info->PublicKey.pbData + MLDSA87_PUBLIC))
			return NULL;
		return set;
	}
	return NULL;
}

static ssh_key *mldsa_key(const ssh_keyalg *alg, ptrlen pub, ptrlen body)
{
	struct cert_mldsa_key *key = snew(struct cert_mldsa_key);
	key->sshk.vt = alg;
	key->public_key = strbuf_dup(pub);
	key->cert_body = body.len ? strbuf_dup(body) : NULL;
	return &key->sshk;
}

static struct ssh2_userkey *cert_mldsa_load(LPCSTR selector, PCCERT_CONTEXT cert, HCERTSTORE store, BOOL x509)
{
	const cert_mldsa_params *set = mldsa_cert_params(cert);
	if (!set || (set->raw == &ssh_mldsa87_p384 && !cert_is_capipath(selector))) return NULL;

	// Keep the signing key in the provider and preserve the optional chain.
	BYTE *body = NULL;
	size_t len = 0;
	x509 = x509 && set->x509 && cert_build_x509_public_blob_body(cert, store, &body, &len);

	const CRYPT_BIT_BLOB *pub = &cert->pCertInfo->SubjectPublicKeyInfo.PublicKey;
	ssh2_userkey *userkey = snew(ssh2_userkey);
	userkey->key = mldsa_key(x509 ? set->x509 : set->raw,
		make_ptrlen(pub->pbData, pub->cbData), make_ptrlen(body, len));
	userkey->comment = dupstr(selector);
	sfree(body);
	return userkey;
}

static ssh_key *mldsa_new_pub(const ssh_keyalg *alg, ptrlen blob)
{
	const cert_mldsa_params *set = alg->extra;
	if (alg == set->raw)
	{
		BinarySource src[1];
		BinarySource_BARE_INIT_PL(src, blob);
		if (!ptrlen_eq_string(get_string(src), alg->ssh_id)) return NULL;
		ptrlen pub = get_string(src);
		if (get_err(src) || get_avail(src)) return NULL;
		if (alg == &ssh_mldsa87_p384)
		{
			// SSH prefixes the uncompressed point with a length. CNG concatenates it directly.
			const BYTE *p = pub.ptr;
			if (pub.len != set->public_len + 4 || GET_32BIT_MSB_FIRST(p + MLDSA87_PUBLIC) != P384_POINT ||
				!mldsa87_p384_point_valid(p + MLDSA87_PUBLIC + 4)) return NULL;
			BYTE native[MLDSA87_PUBLIC + P384_POINT];
			memcpy(native, p, MLDSA87_PUBLIC);
			memcpy(native + MLDSA87_PUBLIC, p + MLDSA87_PUBLIC + 4, P384_POINT);
			return mldsa_key(alg, make_ptrlen(native, sizeof(native)), make_ptrlen(NULL, 0));
		}
		if (pub.len != set->public_len) return NULL;
		return mldsa_key(alg, pub, make_ptrlen(NULL, 0));
	}

	// Bind the SSH algorithm to the leaf key, independently of the issuer's algorithm.
	LPCBYTE body, leaf;
	size_t body_len, leaf_len;
	if (!cert_parse_x509_public_blob(alg->ssh_id, blob.ptr, blob.len, &body, &body_len, &leaf, &leaf_len))
		return NULL;
	PCCERT_CONTEXT cert = CertCreateCertificateContext(X509_ASN_ENCODING, leaf, (DWORD)leaf_len);
	if (!cert) return NULL;
	const CRYPT_BIT_BLOB *pub = &cert->pCertInfo->SubjectPublicKeyInfo.PublicKey;
	ssh_key *key = mldsa_cert_params(cert) == set ?
		mldsa_key(alg, make_ptrlen(pub->pbData, pub->cbData), make_ptrlen(body, body_len)) : NULL;
	CertFreeCertificateContext(cert);
	return key;
}

static void mldsa_free(ssh_key *sshk)
{
	struct cert_mldsa_key *key = container_of(sshk, struct cert_mldsa_key, sshk);
	strbuf_free(key->public_key);
	if (key->cert_body) strbuf_free(key->cert_body);
	sfree(key);
}

static void mldsa_public_blob(ssh_key *sshk, BinarySink *bs)
{
	struct cert_mldsa_key *key = container_of(sshk, struct cert_mldsa_key, sshk);
	put_stringz(bs, sshk->vt->ssh_id);
	if (key->cert_body)
		put_datapl(bs, ptrlen_from_strbuf(key->cert_body));
	else if (sshk->vt == &ssh_mldsa87_p384)
	{
		put_uint32(bs, MLDSA87_PUBLIC + 4 + P384_POINT);
		put_data(bs, key->public_key->u, MLDSA87_PUBLIC);
		put_string(bs, key->public_key->u + MLDSA87_PUBLIC, P384_POINT);
	}
	else
		put_stringpl(bs, ptrlen_from_strbuf(key->public_key));
}

// DER integers and SSH mpints have identical signed contents. Only their framing differs.
static strbuf *mldsa87_p384_signature(ptrlen sig, bool to_ssh)
{
	BinarySource src[1];
	BinarySource_BARE_INIT_PL(src, sig);
	ptrlen ml = get_data(src, MLDSA87_SIG), parts[2];
	if (to_ssh)
	{
		if (get_byte(src) != 0x30) return NULL;
		size_t len = get_byte(src);
		if (len != get_avail(src)) return NULL;
	}
	for (size_t i = 0; i < 2; i++)
	{
		if (to_ssh && get_byte(src) != 0x02) return NULL;
		parts[i] = to_ssh ? get_pstring(src) : get_string(src);
		LPCBYTE value;
		size_t len;
		if (get_err(src) || !cert_der_positive_integer(parts[i].ptr, parts[i].len, &value, &len) || len > 48)
			return NULL;
	}
	if (get_avail(src)) return NULL;

	strbuf *out = strbuf_new();
	put_datapl(out, ml);
	if (!to_ssh)
	{
		put_byte(out, 0x30);
		put_byte(out, (BYTE)(4 + parts[0].len + parts[1].len));
	}
	for (size_t i = 0; i < 2; i++)
	{
		if (to_ssh) put_uint32(out, (DWORD)parts[i].len);
		else put_uint16(out, 0x0200 | (BYTE)parts[i].len);
		put_datapl(out, parts[i]);
	}
	return out;
}

static bool mldsa_verify(ssh_key *sshk, ptrlen signature, ptrlen data)
{
	const cert_mldsa_params *set = sshk->vt->extra;
	struct cert_mldsa_key *key = container_of(sshk, struct cert_mldsa_key, sshk);
	BinarySource src[1];
	BinarySource_BARE_INIT_PL(src, signature);
	if (!ptrlen_eq_string(get_string(src), set->raw->ssh_id)) return false;
	ptrlen sig = get_string(src);
	if (get_err(src) || get_avail(src) || data.len > MAXDWORD) return false;
	bool composite = sshk->vt == &ssh_mldsa87_p384;
	if (!composite && sig.len != set->signature_len) return false;

	// CNG verifies the original SSH message, including both components for composite keys.
	CERT_PUBLIC_KEY_INFO info = { 0 };
	info.Algorithm.pszObjId = (LPSTR)set->oid;
	info.PublicKey.pbData = key->public_key->u;
	info.PublicKey.cbData = set->public_len;
	BCRYPT_KEY_HANDLE handle = NULL;
	if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &info, 0, NULL, &handle)) return false;
	strbuf *native = composite ? mldsa87_p384_signature(sig, false) : NULL;
	if (native) sig = ptrlen_from_strbuf(native);
	bool valid = (!composite || native) && BCryptVerifySignature(handle, NULL, (PUCHAR)data.ptr, (ULONG)data.len,
		(PUCHAR)sig.ptr, (ULONG)sig.len, 0) == 0;
	if (native) strbuf_free(native);
	BCryptDestroyKey(handle);
	return valid;
}

static int mldsa_pubkey_bits(const ssh_keyalg *alg, ptrlen blob)
{
	ssh_key *key = mldsa_new_pub(alg, blob);
	if (!key) return -1;
	mldsa_free(key);
	if (alg == &ssh_mldsa87_p384) return 640;
	const cert_mldsa_params *set = alg->extra;
	return 8 * set->public_len;
}

static char *mldsa_cache_str(ssh_key *sshk)
{
	struct cert_mldsa_key *key = container_of(sshk, struct cert_mldsa_key, sshk);
	return strbuf_to_str(base64_encode_sb(ptrlen_from_strbuf(key->public_key), 0));
}

static key_components *mldsa_components(ssh_key *sshk)
{
	struct cert_mldsa_key *key = container_of(sshk, struct cert_mldsa_key, sshk);
	key_components *kc = key_components_new();
	key_components_add_text(kc, "key_type", sshk->vt->ssh_id);
	key_components_add_binary(kc, "public_key", ptrlen_from_strbuf(key->public_key));
	return kc;
}

static char *mldsa_desc(const ssh_keyalg *alg)
{
	if (alg == &ssh_mldsa87_p384) return dupstr("ML-DSA-87 + P-384");
	const cert_mldsa_params *set = alg->extra;
	return dupprintf("ML-DSA-%s%s", set->raw->ssh_id + strlen("ssh-mldsa-"), alg == set->x509 ? " (X.509v3)" : "");
}

// Provider-backed keys have no private key file representation.
static ssh_key *mldsa_new_priv(const ssh_keyalg *alg, ptrlen pub, ptrlen priv)
{
	return NULL;
}

static ssh_key *mldsa_new_priv_openssh(const ssh_keyalg *alg, BinarySource *src)
{
	return NULL;
}

static bool mldsa_has_private(ssh_key *key)
{
	return false;
}

static char *mldsa_invalid(ssh_key *key, unsigned flags)
{
	return NULL;
}

#define MLDSA_ALG(id, index) { \
	.new_pub = mldsa_new_pub, .new_priv = mldsa_new_priv, .new_priv_openssh = mldsa_new_priv_openssh, \
	.freekey = mldsa_free, .invalid = mldsa_invalid, .sign = nullkey_sign, .verify = mldsa_verify, \
	.public_blob = mldsa_public_blob, .has_private = mldsa_has_private, .cache_str = mldsa_cache_str, \
	.components = mldsa_components, .base_key = nullkey_base_key, .pubkey_bits = mldsa_pubkey_bits, \
	.supported_flags = nullkey_supported_flags, .alternate_ssh_id = nullkey_alternate_ssh_id, \
	.alg_desc = mldsa_desc, .variable_size = nullkey_variable_size_no, \
	.ssh_id = id, .cache_id = id, .extra = &mldsa_sets[index], \
}

const ssh_keyalg ssh_mldsa_44 = MLDSA_ALG("ssh-mldsa-44", 0);
const ssh_keyalg ssh_mldsa_65 = MLDSA_ALG("ssh-mldsa-65", 1);
const ssh_keyalg ssh_mldsa_87 = MLDSA_ALG("ssh-mldsa-87", 2);
const ssh_keyalg ssh_mldsa87_p384 = MLDSA_ALG(SSH_MLDSA87_P384, 3);
const ssh_keyalg ssh_x509v3_mldsa_44 = MLDSA_ALG("x509v3-mldsa-44", 0);
const ssh_keyalg ssh_x509v3_mldsa_65 = MLDSA_ALG("x509v3-mldsa-65", 1);
const ssh_keyalg ssh_x509v3_mldsa_87 = MLDSA_ALG("x509v3-mldsa-87", 2);

static struct ssh2_userkey* cert_get_ssh_userkey(
	LPCSTR szCert, PCERT_CONTEXT pCertContext, HCERTSTORE hCertStore,
	BOOL bAttemptX509)
{
	ssh_key *publicKey = NULL;

	/* FIDO certificates are synthetic containers, not RFC 6187 identities. */
	BOOL fido = cert_is_fidopath(szCert);
	bAttemptX509 = bAttemptX509 && !fido && pCertContext->pCertInfo->dwVersion == CERT_V3 &&
		cert_check_x509_usage(pCertContext, NULL);

	// get a convenience pointer to the algorithm identifier
	LPCSTR sAlgoId = pCertContext->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
	LPCSTR sSigAlgId = pCertContext->pCertInfo->SignatureAlgorithm.pszObjId;

	// get convenience pointer to public key blob
	PCRYPT_BIT_BLOB pPubKey = _ADDRESSOF(pCertContext->pCertInfo->SubjectPublicKeyInfo.PublicKey);

	// Handle RSA Keys
	if (strcmp(sAlgoId, szOID_RSA_RSA) == 0)
	{
		DWORD cbPublicKeyBlob = 0;
		LPBYTE pbPublicKeyBlob = NULL;
		if (CryptDecodeObjectEx(X509_ASN_ENCODING, RSA_CSP_PUBLICKEYBLOB, pPubKey->pbData,
			pPubKey->cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &pbPublicKeyBlob, &cbPublicKeyBlob))
		{
			unsigned char* pCertData = NULL;
			size_t iCertDataLen = 0;
			if (bAttemptX509 && !cert_build_x509_public_blob_body(pCertContext, hCertStore, &pCertData, &iCertDataLen))
			{
				bAttemptX509 = FALSE;
			}

			// create a new putty rsa structure fill out all non-private params
			struct RSAKey* rsa;
			struct x509_ssh_rsa_key* xkey = NULL;
			// If X.509v3 behavior is enabled, allocate the X.509 wrapper struct and load the cert data
			if (bAttemptX509) {
				xkey = snew(struct x509_ssh_rsa_key);
				*xkey = (struct x509_ssh_rsa_key){0};
				rsa = &xkey->rsa;
				rsa->sshk.vt = &ssh_x509v3_ssh_rsa;
				xkey->cert_data = pCertData;
				xkey->cert_len = iCertDataLen;
			} else {
				rsa = snew(struct RSAKey);
				*rsa = (struct RSAKey){0};
				rsa->sshk.vt = &ssh_rsa;
			}

			RSAPUBKEY* pPublicKey = (RSAPUBKEY*)(pbPublicKeyBlob + sizeof(BLOBHEADER));
			rsa->bits = pPublicKey->bitlen;
			rsa->bytes = pPublicKey->bitlen / 8;
			rsa->exponent = mp_from_integer(pPublicKey->pubexp);
			rsa->modulus = mp_from_bytes_le(make_ptrlen(pPublicKey + 1, rsa->bytes));
			rsa->comment = dupstr(szCert);

			publicKey = &rsa->sshk;
		}

		LocalFree(pbPublicKeyBlob);
	}

	// Handle EDDSA Keys
	else if (fido && !strcmp(sAlgoId, szOID_ECC_PUBLIC_KEY) && !strcmp(sSigAlgId, szOID_ED25519))
	{
		const int iKeyBytes = 32;
		if (pPubKey->cbData != 1 + 2 * iKeyBytes || pPubKey->pbData[0] != 0x04) return NULL;
		LPBYTE pPubKeyData = &pPubKey->pbData[1];

		// FIDO stores the Ed25519 encoding in the first coordinate of a synthetic certificate.
		const struct ec_curve *curve;
		const ssh_keyalg *alg;
		if (!ec_ed_alg_and_curve_by_bits(256, &curve, &alg)) return NULL;
		struct eddsa_key *ec = snew(struct eddsa_key);
		*ec = (struct eddsa_key){0};
		ec->curve = curve;
		ec->sshk.vt = &ssh_ecdsa_ed25519_sk;

		// calculate public key
		mp_int* y = mp_from_bytes_le(make_ptrlen(pPubKeyData, iKeyBytes));
		unsigned desired_x_parity = mp_get_bit(y, ec->curve->fieldBytes * 8 - 1);
		mp_set_bit(y, ec->curve->fieldBytes * 8 - 1, 0);
		ec->publicKey = ecc_edwards_point_new_from_y(ec->curve->e.ec, y, desired_x_parity);
		mp_free(y);
		if (!ec->publicKey)
		{
			sfree(ec);
			return NULL;
		}
		ec->appid = dupstr(IDEN_SPLIT(szCert));

		publicKey = &ec->sshk;
	}

	// Handle ECDSA Keys
	else if (strcmp(sAlgoId, szOID_ECC_PUBLIC_KEY) == 0)
	{
		// Validate the SPKI and select the exact named NIST curve.
		BCRYPT_KEY_HANDLE hBCryptKey = NULL;
		if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING,
			&pCertContext->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &hBCryptKey))
			return NULL;
		BCryptDestroyKey(hBCryptKey);

		// An uncompressed point has a one-byte prefix and two fixed-width coordinates.
		DWORD iKeyLength;
		const ssh_keyalg *x509Alg, *fidoAlg;
		switch (pPubKey->cbData)
		{
		case 1 + 2 * 32:
			iKeyLength = 256;
			x509Alg = &ssh_x509v3_ecdsa_nistp256;
			fidoAlg = &ssh_ecdsa_nistp256_sk;
			break;
		case 1 + 2 * 48:
			iKeyLength = 384;
			x509Alg = &ssh_x509v3_ecdsa_nistp384;
			fidoAlg = &ssh_ecdsa_nistp384_sk;
			break;
		case 1 + 2 * 66:
			iKeyLength = 521;
			x509Alg = &ssh_x509v3_ecdsa_nistp521;
			fidoAlg = &ssh_ecdsa_nistp521_sk;
			break;
		default:
			return NULL;
		}

		// Check the named curve OID against the length of the uncompressed point.
		LPCBYTE pEncodedPoint;
		size_t iEncodedPointLen;
		if (!cert_x509_ecdsa_public_key(x509Alg->ssh_id, pCertContext->pbCertEncoded,
			pCertContext->cbCertEncoded, &pEncodedPoint, &iEncodedPointLen))
			return NULL;

		// Validate the public point before allocating its provider-specific wrapper.
		const struct ec_curve *curve;
		const ssh_keyalg *alg;
		if (!ec_nist_alg_and_curve_by_bits(iKeyLength, &curve, &alg)) return NULL;
		WeierstrassPoint *point = cert_decode_nist_point(curve, pEncodedPoint, iEncodedPointLen);
		if (!point) return NULL;

		unsigned char* pCertData = NULL;
		size_t iCertDataLen = 0;
		if (bAttemptX509 && !cert_build_x509_public_blob_body(pCertContext, hCertStore, &pCertData, &iCertDataLen))
		{
			bAttemptX509 = FALSE;
		}

		struct ecdsa_key *ec;
		if (bAttemptX509)
		{
			struct x509_ssh_ecdsa_key *xkey = snew(struct x509_ssh_ecdsa_key);
			xkey->cert_data = pCertData;
			xkey->cert_len = iCertDataLen;
			ec = &xkey->ecdsa;
			alg = x509Alg;
		}
		else
		{
			ec = snew(struct ecdsa_key);
			if (fido) alg = fidoAlg;
		}

		*ec = (struct ecdsa_key){0};
		ec->sshk.vt = alg;
		ec->curve = curve;
		ec->publicKey = point;
		if (fido) ec->appid = dupstr(IDEN_SPLIT(szCert));

		publicKey = &ec->sshk;
	}
	else if (!fido)
	{
		return cert_mldsa_load(szCert, pCertContext, hCertStore, bAttemptX509);
	}

	if (!publicKey) return NULL;

	struct ssh2_userkey *userkey = snew(struct ssh2_userkey);
	userkey->key = publicKey;
	userkey->comment = dupstr(szCert);
	return userkey;
}

struct ssh2_userkey* cert_load_key_with_x509(
	LPCSTR szCert, BOOL bAttemptX509)
{
	// sanity check
	if (!cert_is_certpath(szCert)) return NULL;
	LPSTR szResolvedCert = NULL;

	// if asterisk is specified, then prompt for certificate
	BOOL bDynamicLookup = strcmp(IDEN_SPLIT(szCert), "*") == 0;
	BOOL bDynamicLookupAutoSelect = strcmp(IDEN_SPLIT(szCert), "**") == 0;
	if (bDynamicLookup || bDynamicLookupAutoSelect)
	{
		szResolvedCert = cert_prompt(szCert, bDynamicLookupAutoSelect, NULL);
		if (szResolvedCert == NULL) return NULL;
		szCert = szResolvedCert;
	}

	// load certificate context
	PCERT_CONTEXT pCertContext = NULL;
	HCERTSTORE hCertStore = NULL;
	if (cert_load_cert(szCert, &pCertContext, &hCertStore) == FALSE)
	{
		sfree(szResolvedCert);
		return NULL;
	}

	// get the public key data
	struct ssh2_userkey* pUserKey = cert_get_ssh_userkey(
		szCert, pCertContext, hCertStore, bAttemptX509);
	CertFreeCertificateContext(pCertContext);
	if (hCertStore != NULL) CertCloseStore(hCertStore, 0);
	sfree(szResolvedCert);
	return pUserKey;
}

struct ssh2_userkey* cert_load_key(LPCSTR szCert)
{
	return cert_load_key_with_x509(szCert, cert_auth_x509_enabled(CERT_QUERY));
}

LPSTR cert_key_string(LPCSTR szCert, BOOL bIncludeSubject)
{
	// Use the same certificate snapshot for the public key, selector and optional subject.
	PCERT_CONTEXT cert = NULL;
	HCERTSTORE store = NULL;
	if (!cert_load_cert(szCert, &cert, &store)) return NULL;

	BOOL useX509 = cert_auth_x509_enabled(CERT_QUERY);
	struct ssh2_userkey *key = cert_get_ssh_userkey(szCert, cert, store, useX509);
	if (key && bIncludeSubject)
	{
		char *name = cert_is_fidopath(szCert) ? dupstr(IDEN_SPLIT(szCert)) : cert_subject_name(cert, TRUE);
		if (name)
		{
			sfree(key->comment);
			key->comment = dupcat(szCert, " ", name);
			sfree(name);
		}
	}
	CertFreeCertificateContext(cert);
	if (store) CertCloseStore(store, 0);
	if (!key) return NULL;

	char *result = ssh2_pubkey_openssh_str(key);
	ssh_key_free(key->key);
	sfree(key->comment);
	sfree(key);
	return result;
}

static void cert_free_loaded_userkey(struct ssh2_userkey* userkey, const ssh_keyalg* actual_vt)
{
	if (userkey == NULL) return;

	if (userkey->key != NULL)
	{
		/* Always dispatch destruction through the vtable matching the allocation. */
		if (actual_vt != NULL) userkey->key->vt = actual_vt;
		if (userkey->key->vt != NULL) ssh_key_free(userkey->key);
	}

	sfree(userkey->comment);
	sfree(userkey);
}

static struct ssh2_userkey* cert_load_compatible_key(
	LPCSTR szCert, const ssh_keyalg* requested_vt,
	const ssh_keyalg** actual_vt_out)
{
	struct ssh2_userkey* userkey = cert_load_key_with_x509(
		szCert, cert_keyalg_is_x509(requested_vt));

	if (userkey == NULL || userkey->key == NULL || userkey->key->vt == NULL)
	{
		cert_free_loaded_userkey(userkey, NULL);
		return NULL;
	}

	const ssh_keyalg* actual_vt = userkey->key->vt;
	if (requested_vt != NULL && !cert_keyalgs_compatible(actual_vt, requested_vt))
	{
		cert_free_loaded_userkey(userkey, actual_vt);
		return NULL;
	}

	if (requested_vt != NULL)
	{
		/* Retain a compatible alias (for example, an RSA hash variant). */
		userkey->key->vt = requested_vt;
		char* invalid = ssh_key_invalid(userkey->key, 0);
		if (invalid != NULL)
		{
			sfree(invalid);
			cert_free_loaded_userkey(userkey, actual_vt);
			return NULL;
		}
	}
	if (actual_vt_out != NULL) *actual_vt_out = actual_vt;

	return userkey;
}

struct ssh2_userkey* cert_load_key_for_keyalg(
	LPCSTR szCert, const ssh_keyalg* requested_vt)
{
	return cert_load_compatible_key(szCert, requested_vt, NULL);
}

BOOL cert_sign_for_keyalg(LPCSTR szCert, const ssh_keyalg* requested_vt,
	const void* expected_blob, size_t expected_blob_len,
	LPCBYTE pDataToSign, int iDataToSignLen, int iAgentFlags, struct strbuf* pSignature)
{
	const ssh_keyalg* actual_vt = NULL;
	struct ssh2_userkey* userkey = cert_load_compatible_key(
		szCert, requested_vt, &actual_vt);
	if (userkey == NULL) return FALSE;

	BOOL bSigned = cert_sign(userkey, expected_blob, expected_blob_len,
		pDataToSign, iDataToSignLen, iAgentFlags, pSignature);

	cert_free_loaded_userkey(userkey, actual_vt);
	return bSigned;
}

BOOL cert_test_hash(LPCSTR szCert, DWORD iHashRequest)
{
	if (cert_is_capipath(szCert))
	{
		return cert_capi_test_hash(szCert, iHashRequest);
	}
	else if (cert_is_pkcspath(szCert))
	{
		return cert_pkcs_test_hash(szCert, iHashRequest);
	}
	else if (cert_is_fidopath(szCert))
	{
		return cert_fido_test_hash(szCert, iHashRequest);
	}

	return TRUE;
}

typedef enum CERT_HASHALG
{
	CERT_HASH_INVALID,
	CERT_HASH_SHA1,
	CERT_HASH_SHA256,
	CERT_HASH_SHA384,
	CERT_HASH_SHA512
} CERT_HASHALG;

static CERT_HASHALG cert_hash_alg_from_name(LPCSTR szAlgo)
{
	if (szAlgo == NULL) return CERT_HASH_INVALID;
	if (strstartswith(szAlgo, "x509v3-"))
		szAlgo += strlen("x509v3-");

	if (!strcmp(szAlgo, "rsa-sha2-512") ||
		!strcmp(szAlgo, "ecdsa-sha2-nistp521") ||
		!strcmp(szAlgo, "sk-ecdsa-sha2-nistp521@openssh.com"))
		return CERT_HASH_SHA512;

	if (!strcmp(szAlgo, "ecdsa-sha2-nistp384") ||
		!strcmp(szAlgo, "sk-ecdsa-sha2-nistp384@openssh.com"))
		return CERT_HASH_SHA384;

	if (!strcmp(szAlgo, "rsa-sha2-256") ||
		!strcmp(szAlgo, "rsa2048-sha256") ||
		!strcmp(szAlgo, "ecdsa-sha2-nistp256") ||
		!strcmp(szAlgo, "sk-ecdsa-sha2-nistp256@openssh.com") ||
		!strcmp(szAlgo, "sk-ssh-ed25519@openssh.com"))
		return CERT_HASH_SHA256;

	return !strcmp(szAlgo, "ssh-rsa") ? CERT_HASH_SHA1 : CERT_HASH_INVALID;
}

static LPCSTR cert_signature_alg(
	struct ssh2_userkey* userkey, int iAgentFlags, const cert_mldsa_params *mldsa)
{
	if (userkey == NULL || userkey->key == NULL ||
		userkey->key->vt == NULL || userkey->key->vt->ssh_id == NULL ||
		((unsigned)iAgentFlags & ~ssh_key_supported_flags(userkey->key)))
	{
		return NULL;
	}

	LPCSTR szAlgo = userkey->key->vt->ssh_id;
	if (mldsa) return mldsa->raw->ssh_id;
	if (!strcmp(szAlgo, "x509v3-ssh-rsa"))
		return (iAgentFlags & SSH_AGENT_RSA_SHA2_256) ?
			"rsa2048-sha256" : "ssh-rsa";
	if (strstartswith(szAlgo, "x509v3-"))
		return szAlgo + strlen("x509v3-");

	if (!strcmp(szAlgo, "ssh-rsa"))
	{
		if (iAgentFlags & SSH_AGENT_RSA_SHA2_512) return "rsa-sha2-512";
		if (iAgentFlags & SSH_AGENT_RSA_SHA2_256) return "rsa-sha2-256";
	}

	return szAlgo;
}

BOOL cert_hash_alg(LPCSTR szAlgo, DWORD iHashRequest,
	DWORD* piHashAlg, LPCWSTR* psHashAlgId)
{
	CERT_HASHALG iResolvedHash = cert_hash_alg_from_name(szAlgo);
	if (iHashRequest == SSH_AGENT_RSA_SHA2_256)
		iResolvedHash = CERT_HASH_SHA256;
	else if (iHashRequest == SSH_AGENT_RSA_SHA2_512)
		iResolvedHash = CERT_HASH_SHA512;
	else if (iHashRequest != 0)
		return FALSE;
	if (iResolvedHash == CERT_HASH_INVALID) return FALSE;

	if (piHashAlg != NULL) *piHashAlg = CALG_SHA1;
	/* BCRYPT_SHA*_ALGORITHM and NCRYPT_SHA*_ALGORITHM share values. */
	if (psHashAlgId != NULL) *psHashAlgId = BCRYPT_SHA1_ALGORITHM;

	switch (iResolvedHash)
	{
	case CERT_HASH_SHA256:
		if (piHashAlg != NULL) *piHashAlg = CALG_SHA_256;
		if (psHashAlgId != NULL) *psHashAlgId = BCRYPT_SHA256_ALGORITHM;
		break;

	case CERT_HASH_SHA384:
		if (piHashAlg != NULL) *piHashAlg = CALG_SHA_384;
		if (psHashAlgId != NULL) *psHashAlgId = BCRYPT_SHA384_ALGORITHM;
		break;

	case CERT_HASH_SHA512:
		if (piHashAlg != NULL) *piHashAlg = CALG_SHA_512;
		if (psHashAlgId != NULL) *psHashAlgId = BCRYPT_SHA512_ALGORITHM;
		break;

	case CERT_HASH_SHA1:
	default:
		break;
	}

	return TRUE;
}

LPBYTE cert_get_hash(LPCSTR szAlgo, LPCBYTE pDataToHash, DWORD iDataToHashSize, DWORD* iHashedDataSize, BOOL bRequestDigest)
{
	if (iHashedDataSize == NULL || (pDataToHash == NULL && iDataToHashSize != 0))
		return NULL;
	*iHashedDataSize = 0;

	const BYTE OID_SHA1[] = {
			0x30, 0x21, //  type Sequence, length 0x21 (33)
			0x30, 0x09, //  type Sequence, length 0x09 (9)
			0x06, 0x05, //  type OID, length 0x05 (5)
			0x2b, 0x0e, 0x03, 0x02, 0x1a, //  id-sha1 OID
			0x05, 0x00, //  type NULL, length 0x0 (0)
			0x04, 0x14  //  type Octet string, length 0x14 (20), followed by sha1 hash
	};
	const BYTE OID_SHA256[] = {
			0x30, 0x31, //  type Sequence, length 0x31 (49)
			0x30, 0x0d, //  type Sequence, length 0x0d (13)
			0x06, 0x09, //  type OID, length 0x09 (9)
			0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, //  id-sha256 OID
			0x05, 0x00, //  type NULL, length 0x0 (0)
			0x04, 0x20  //  type Octet string, length 0x20 (32), followed by sha256 hash
	};
	const BYTE OID_SHA384[] = {
			0x30, 0x41, //  type Sequence, length 0x41 (65)
			0x30, 0x0d, //  type Sequence, length 0x0d (13)
			0x06, 0x09, //  type OID, length 0x09 (9)
			0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, //  id-sha384 OID
			0x05, 0x00, //  type NULL, length 0x0 (0)
			0x04, 0x30  //  type Octet string, length 0x30 (48), followed by sha384 hash
	};
	const BYTE OID_SHA512[] = {
			0x30, 0x51, //  type Sequence, length 0x51 (81)
			0x30, 0x0d, //  type Sequence, length 0x0d (13)
			0x06, 0x09, //  type OID, length 0x09 (9)
			0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, //  id-sha512 OID
			0x05, 0x00, //  type NULL, length 0x0 (0)
			0x04, 0x40  //  type Octet string, length 0x40 (64), followed by sha512 hash
	};

	// for rsa, prepend the hash digest if requested
	size_t iDigestSize = 0;
	LPBYTE pDigest = NULL;
	LPCWSTR sHashAlgId;

	const BOOL bNeedsDigest = bRequestDigest && szAlgo != NULL && (strstr(szAlgo, "rsa") != NULL);
	CERT_HASHALG iHashAlg = cert_hash_alg_from_name(szAlgo);
	if (iHashAlg == CERT_HASH_INVALID || !cert_hash_alg(szAlgo, 0, NULL, &sHashAlgId))
	{
		return NULL;
	}
	switch (iHashAlg)
	{
	case CERT_HASH_SHA256:
		if (bNeedsDigest)
		{
			iDigestSize = sizeof(OID_SHA256);
			pDigest = (LPBYTE)OID_SHA256;
		}
		break;

	case CERT_HASH_SHA384:
		if (bNeedsDigest)
		{
			iDigestSize = sizeof(OID_SHA384);
			pDigest = (LPBYTE)OID_SHA384;
		}
		break;

	case CERT_HASH_SHA512:
		if (bNeedsDigest)
		{
			iDigestSize = sizeof(OID_SHA512);
			pDigest = (LPBYTE)OID_SHA512;
		}
		break;

	case CERT_HASH_SHA1:
	default:
		if (bNeedsDigest)
		{
			iDigestSize = sizeof(OID_SHA1);
			pDigest = (LPBYTE)OID_SHA1;
		}
		break;
	}

	BCRYPT_ALG_HANDLE hAlg = NULL;
	BCRYPT_HASH_HANDLE hHash = NULL;
	DWORD iPropSize = 0;
	LPBYTE pHashData = NULL;
	// acquire crypto provider, hash data, and export hashed binary data
	if (BCryptOpenAlgorithmProvider(&hAlg, sHashAlgId, NULL, 0) != STATUS_SUCCESS ||
		BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PBYTE)iHashedDataSize, sizeof(DWORD), &iPropSize, 0) != STATUS_SUCCESS ||
		(pHashData = snewn(*iHashedDataSize + iDigestSize, BYTE)) == NULL ||
		BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0) != STATUS_SUCCESS ||
		BCryptHashData(hHash, (PBYTE)pDataToHash, iDataToHashSize, 0) != STATUS_SUCCESS ||
		BCryptFinishHash(hHash, pHashData + iDigestSize, (ULONG)*iHashedDataSize, 0) != STATUS_SUCCESS)
	{
		// something failed
		if (pHashData != NULL)
		{
			sfree(pHashData);
			pHashData = NULL;
		}
		*iHashedDataSize = 0;
	}

	// prepend the digest if necessary
	if (bNeedsDigest && pHashData != NULL)
	{
		*iHashedDataSize += iDigestSize;
		memcpy(pHashData, pDigest, iDigestSize);
	}

	// cleanup and return
	if (hHash != NULL) BCryptDestroyHash(hHash);
	if (hAlg != NULL) BCryptCloseAlgorithmProvider(hAlg, 0);
	return pHashData;
}

static BOOL cert_public_blob_matches(struct ssh2_userkey* userkey, LPCBYTE pExpectedBlob, size_t iExpectedBlobLen)
{
	ptrlen expected = make_ptrlen(pExpectedBlob, iExpectedBlobLen);
	strbuf* actual = strbuf_new();
	ssh_key_public_blob(userkey->key, BinarySink_UPCAST(actual));
	if (!cert_keyalg_is_x509(userkey->key->vt))
	{
		BOOL bMatches = ptrlen_eq_ptrlen(expected, ptrlen_from_strbuf(actual));
		strbuf_free(actual);
		return bMatches;
	}

	// Bind X.509 signing to the leaf certificate while allowing chain refreshes.
	const ssh_keyalg* expected_vt = pubkey_blob_to_alg(expected);
	if (expected_vt == NULL || !cert_keyalg_is_x509(expected_vt) ||
		!cert_keyalgs_compatible(userkey->key->vt, expected_vt))
	{
		strbuf_free(actual);
		return FALSE;
	}

	LPCBYTE pExpectedBody, pExpectedLeaf, pActualBody, pActualLeaf;
	size_t iExpectedBodyLen, iExpectedLeafLen, iActualBodyLen, iActualLeafLen;
	BOOL bMatches = cert_parse_x509_public_blob(expected_vt->ssh_id, pExpectedBlob, iExpectedBlobLen,
		&pExpectedBody, &iExpectedBodyLen, &pExpectedLeaf, &iExpectedLeafLen) &&
		cert_parse_x509_public_blob(userkey->key->vt->ssh_id, actual->s, actual->len,
			&pActualBody, &iActualBodyLen, &pActualLeaf, &iActualLeafLen) &&
		iExpectedLeafLen == iActualLeafLen &&
		memcmp(pExpectedLeaf, pActualLeaf, iExpectedLeafLen) == 0;
	strbuf_free(actual);
	return bMatches;
}

BOOL cert_sign(struct ssh2_userkey* userkey,
	LPCBYTE pExpectedBlob, size_t iExpectedBlobLen,
	LPCBYTE pDataToSign, int iDataToSignLen, int iAgentFlags,
	struct strbuf* pSignature)
{
	LPBYTE pRawSig = NULL;
	DWORD iCounter = 0;
	BYTE iFlags = 0;
	int iRawSigLen = 0;

	if (userkey == NULL || userkey->key == NULL || userkey->key->vt == NULL ||
		userkey->comment == NULL || pDataToSign == NULL ||
		iDataToSignLen < 0 || pSignature == NULL)
	{
		return FALSE;
	}

	if (pExpectedBlob != NULL)
	{
		if (!cert_public_blob_matches(userkey, pExpectedBlob, iExpectedBlobLen)) return FALSE;
	}

	// Use the signature algorithm negotiated for this request.
	const cert_mldsa_params *mldsa = cert_mldsa_by_alg(userkey->key->vt);
	LPCSTR sHashAlgName = cert_signature_alg(userkey, iAgentFlags, mldsa);
	if (!sHashAlgName || (!mldsa && cert_hash_alg_from_name(sHashAlgName) == CERT_HASH_INVALID))
		return FALSE;

	// sign data
	{
		if (cert_is_capipath(userkey->comment))
		{
			pRawSig = cert_capi_sign(userkey, pDataToSign, iDataToSignLen, &iRawSigLen, sHashAlgName);
		}
		else if (cert_is_pkcspath(userkey->comment))
		{
			pRawSig = cert_pkcs_sign(userkey, pDataToSign, iDataToSignLen, &iRawSigLen, sHashAlgName);
		}
		else if (cert_is_fidopath(userkey->comment))
		{
			pRawSig = cert_fido_sign(userkey, pDataToSign, iDataToSignLen, &iRawSigLen, sHashAlgName, &iCounter, &iFlags);
		}

		// sanity check signature
		if (pRawSig == NULL) return FALSE;
	}

	// create full wrapped signature payload
	if (cert_keyalg_is_ecdsa(userkey->key->vt))
	{
		struct ecdsa_key* ec = container_of(
			userkey->key, struct ecdsa_key, sshk);
		size_t iPartLen = (ec->curve->fieldBits + 7) / 8;
		if (iRawSigLen < 0 || (size_t)iRawSigLen != 2 * iPartLen)
		{
			sfree(pRawSig);
			return FALSE;
		}
		// For ECDSA keys the signature is encoded:
		//
		//         string     "sk-ecdsa-sha2-nistpXXX@openssh.com"
		//         string           ecdsa_signature (wrapped)
		//    mpint    r
		//    mpint    s
		//         byte       flags (sk-only)
		//         uint32     counter (sk-only)
		//
		// append algorithm
		put_stringz(pSignature, sHashAlgName);

		// append signatures
		strbuf* pRawSigWrapped = strbuf_new();
		mp_int* r = mp_from_bytes_be(make_ptrlen(&pRawSig[0], iRawSigLen / 2));
		mp_int* s = mp_from_bytes_be(make_ptrlen(&pRawSig[iRawSigLen / 2], iRawSigLen / 2));
		put_mp_ssh2(pRawSigWrapped, r);
		put_mp_ssh2(pRawSigWrapped, s);
		put_stringpl(pSignature, ptrlen_from_strbuf(pRawSigWrapped));
		strbuf_free(pRawSigWrapped);
		mp_free(r);
		mp_free(s);
	}
	else if (userkey->key->vt == &ssh_mldsa87_p384)
	{
		strbuf *sig = mldsa87_p384_signature(make_ptrlen(pRawSig, iRawSigLen), true);
		if (!sig)
		{
			sfree(pRawSig);
			return FALSE;
		}
		put_stringz(pSignature, sHashAlgName);
		put_stringsb(pSignature, sig);
	}
	else if (mldsa || userkey->key->vt == &ssh_ecdsa_ed25519_sk)
	{
		// Both ML-DSA formats and sk-Ed25519 carry a fixed-width signature string.
		if (iRawSigLen != (mldsa ? mldsa->signature_len : 64))
		{
			sfree(pRawSig);
			return FALSE;
		}
		put_stringz(pSignature, sHashAlgName);
		put_string(pSignature, pRawSig, iRawSigLen);
	}
	else if (cert_keyalg_is_rsa(userkey->key->vt))
	{
		if (iRawSigLen <= 0)
		{
			sfree(pRawSig);
			return FALSE;
		}
		// For RSA keys the signature is encoded as:
		//
		// string    algorithm
		// string    signature

		// append algorithm
		put_stringz(pSignature, sHashAlgName);

		/* RFC 6187 encodes RSA s as an unpadded unsigned integer. */
		LPBYTE pEncodedSig = pRawSig;
		int iEncodedSigLen = iRawSigLen;
		if (cert_keyalg_is_x509(userkey->key->vt))
		{
			while (iEncodedSigLen > 0 && *pEncodedSig == 0)
			{
				pEncodedSig++;
				iEncodedSigLen--;
			}
		}

		put_string(pSignature, pEncodedSig, iEncodedSigLen);
	}
	else
	{
		sfree(pRawSig);
		return FALSE;
	}

	// Security-key assertions also include authenticator flags and a counter.
	if (cert_is_fidopath(userkey->comment))
	{
		put_byte(pSignature, iFlags);
		put_uint32(pSignature, iCounter);
	}
	sfree(pRawSig);
	return TRUE;
}

#endif // PUTTY_CAC

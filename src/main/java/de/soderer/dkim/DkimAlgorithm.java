package de.soderer.dkim;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

/**
 * Signature algorithms of DKIM.
 * <p>
 * These are all algorithms, which may be used for DKIM: "rsa-sha256" (RFC 6376) and "ed25519-sha256" (RFC 8463).
 * The former "rsa-sha1" must neither be used for signing nor be accepted for verification (RFC 8301).
 */
public enum DkimAlgorithm {
	/**
	 * RSA with SHA-256, supported by all mail receivers.
	 */
	RSA_SHA256("rsa-sha256", "rsa"),

	/**
	 * Ed25519 with SHA-256 (RFC 8463). Has very short keys and signatures, but is not supported by all mail receivers.
	 * Therefore messages should be signed with an RSA key additionally.
	 */
	ED25519_SHA256("ed25519-sha256", "ed25519");

	/**
	 * ASN.1 encoded object identifier 1.3.101.112 (Ed25519), as contained in every encoded Ed25519 key.
	 */
	private static final byte[] ED25519_OBJECT_IDENTIFIER = { 0x06, 0x03, 0x2B, 0x65, 0x70 };

	/**
	 * Name in the a= tag of a signature.
	 */
	private final String code;
	/**
	 * Name in the k= tag of a key record.
	 */
	private final String keyType;

	/**
	 * Creates the constant.
	 *
	 * @param code name in the a= tag of a signature
	 * @param keyType name in the k= tag of a key record
	 */
	DkimAlgorithm(final String code, final String keyType) {
		this.code = code;
		this.keyType = keyType;
	}

	/**
	 * Returns the name of the algorithm in signatures (a=).
	 *
	 * @return e.g. "rsa-sha256"
	 */
	public String getCode() {
		return code;
	}

	/**
	 * Returns the key type in key records (k=).
	 *
	 * @return e.g. "rsa"
	 */
	public String getKeyType() {
		return keyType;
	}

	/**
	 * Returns the algorithm of a signature.
	 *
	 * @param code value of the a= tag (case insensitive)
	 * @return the algorithm or null, if it is not supported
	 */
	public static DkimAlgorithm getByCode(final String code) {
		for (final DkimAlgorithm algorithm : values()) {
			if (algorithm.code.equalsIgnoreCase(code)) {
				return algorithm;
			}
		}
		return null;
	}

	/**
	 * Returns the algorithm of a key record.
	 *
	 * @param keyType value of the k= tag (case insensitive)
	 * @return the algorithm or null, if the key type is not supported
	 */
	public static DkimAlgorithm getByKeyType(final String keyType) {
		for (final DkimAlgorithm algorithm : values()) {
			if (algorithm.keyType.equalsIgnoreCase(keyType)) {
				return algorithm;
			}
		}
		return null;
	}

	/**
	 * Returns the algorithm, a private or public key can be used for.
	 *
	 * @param key the key
	 * @return the algorithm or null, if the key type cannot be used for DKIM
	 */
	public static DkimAlgorithm getByKey(final Key key) {
		if (key == null) {
			return null;
		} else if ("RSA".equalsIgnoreCase(key.getAlgorithm())) {
			return RSA_SHA256;
		} else if ("Ed25519".equalsIgnoreCase(key.getAlgorithm()) || "EdDSA".equalsIgnoreCase(key.getAlgorithm()) && containsEd25519ObjectIdentifier(key.getEncoded())) {
			// The JDK uses the name "EdDSA" for Ed448 keys, too
			return ED25519_SHA256;
		} else {
			return null;
		}
	}

	/**
	 * Searches the object identifier of Ed25519 in an encoded key.
	 *
	 * @param encodedKey the encoded key or null
	 * @return true if this is an Ed25519 key
	 */
	private static boolean containsEd25519ObjectIdentifier(final byte[] encodedKey) {
		if (encodedKey != null) {
			// The object identifier is located in the short header in front of the key data
			for (int i = 0; i + ED25519_OBJECT_IDENTIFIER.length <= Math.min(encodedKey.length, 16); i++) {
				if (Arrays.equals(encodedKey, i, i + ED25519_OBJECT_IDENTIFIER.length, ED25519_OBJECT_IDENTIFIER, 0, ED25519_OBJECT_IDENTIFIER.length)) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Signs data.
	 *
	 * @param privateKey the private key
	 * @param data the text to sign
	 * @return the signature
	 * @throws GeneralSecurityException if signing fails, e.g. because the key does not fit to this algorithm
	 */
	byte[] sign(final PrivateKey privateKey, final String data) throws GeneralSecurityException {
		final Signature signature = Signature.getInstance(getJcaName());
		signature.initSign(this == ED25519_SHA256 ? toJdkKey(privateKey) : privateKey);
		signature.update(getSignatureInput(data));
		return signature.sign();
	}

	/**
	 * Verifies a signature.
	 *
	 * @param publicKey the public key
	 * @param data the signed text
	 * @param signatureBytes the signature
	 * @return true if the signature is valid
	 * @throws GeneralSecurityException if the verification fails, e.g. because the key does not fit to this algorithm or the signature is malformed
	 */
	boolean verify(final PublicKey publicKey, final String data, final byte[] signatureBytes) throws GeneralSecurityException {
		final Signature signature = Signature.getInstance(getJcaName());
		signature.initVerify(publicKey);
		signature.update(getSignatureInput(data));
		return signature.verify(signatureBytes);
	}

	/**
	 * Returns the name of the algorithm in the Java Cryptography Architecture.
	 *
	 * @return the JCA name
	 */
	private String getJcaName() {
		return this == ED25519_SHA256 ? "Ed25519" : DkimUtilities.SIGNATURE_ALGORITHM_NAME;
	}

	/**
	 * Returns the bytes to be processed by the JCA signature.
	 *
	 * @param data the text to sign
	 * @return the text data, for Ed25519 its SHA-256 hash
	 * @throws GeneralSecurityException if SHA-256 is not available
	 */
	private byte[] getSignatureInput(final String data) throws GeneralSecurityException {
		final byte[] dataBytes = data.getBytes(StandardCharsets.UTF_8);
		// RFC 8463, section 3: the SHA-256 hash is signed. "SHA256withRSA" does the hashing itself
		return this == ED25519_SHA256 ? MessageDigest.getInstance("SHA-256").digest(dataBytes) : dataBytes;
	}

	/**
	 * Converts an Ed25519 key of another security provider (e.g. Bouncy Castle), because the JDK only accepts its own key classes.
	 *
	 * @param privateKey the private key
	 * @return the key as JDK class
	 * @throws GeneralSecurityException if the key cannot be converted
	 */
	private static PrivateKey toJdkKey(final PrivateKey privateKey) throws GeneralSecurityException {
		if (privateKey.getEncoded() == null) {
			// Key within a hardware module, which can only be used by its own provider
			return privateKey;
		}
		return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(privateKey.getEncoded()));
	}
}

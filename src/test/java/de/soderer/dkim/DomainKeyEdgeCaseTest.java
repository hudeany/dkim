package de.soderer.dkim;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Additional tests of {@link DomainKey}: optional tags (h=, s=, g=), key decoding errors and the key check before signing.
 */
@SuppressWarnings("static-method")
public class DomainKeyEdgeCaseTest {
	private static PrivateKey privateKey;
	private static String publicKeyBase64;

	@BeforeAll
	public static void generateKeyPair() throws Exception {
		final KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
		keyPairGenerator.initialize(2048);
		final KeyPair keyPair = keyPairGenerator.generateKeyPair();
		privateKey = keyPair.getPrivate();
		publicKeyBase64 = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
	}

	private static Map<Character, String> minimalTags() {
		final Map<Character, String> tags = new HashMap<>();
		tags.put('p', publicKeyBase64);
		return tags;
	}

	private static Map<Character, String> tagsWith(final char tagName, final String tagValue) {
		final Map<Character, String> tags = minimalTags();
		tags.put(tagName, tagValue);
		return tags;
	}

	@Test
	public void testMinimalKeyRecordUsesDefaults() throws Exception {
		final DomainKey domainKey = new DomainKey(minimalTags());
		assertTrue(domainKey.getServiceTypes().contains("*"));
		assertTrue(domainKey.getGranularity().matcher("").matches());
		assertTrue(domainKey.getGranularity().matcher("anything").matches());
		assertTrue(domainKey.getTimestamp() <= System.currentTimeMillis());
	}

	@Test
	public void testAcceptedHashAlgorithms() {
		assertDoesNotThrow(() -> new DomainKey(tagsWith('h', "sha256")));
		assertDoesNotThrow(() -> new DomainKey(tagsWith('h', "sha1:sha256")));
		assertDoesNotThrow(() -> new DomainKey(tagsWith('h', " SHA1 : SHA256 ")));

		final Exception exception = assertThrows(Exception.class, () -> new DomainKey(tagsWith('h', "sha1:sha512")));
		assertTrue(exception.getMessage().contains("Incompatible hash algorithms"));
	}

	@Test
	public void testAcceptedServiceTypes() throws Exception {
		assertTrue(new DomainKey(tagsWith('s', "email")).getServiceTypes().contains("email"));
		assertEquals(2, new DomainKey(tagsWith('s', "other : email")).getServiceTypes().size());
		assertThrows(Exception.class, () -> new DomainKey(tagsWith('s', "other")));
	}

	@Test
	public void testKeyTypeIsCaseInsensitive() {
		assertDoesNotThrow(() -> new DomainKey(tagsWith('k', "RSA")));
	}

	@Test
	public void testUndecodablePublicKey() {
		// Valid base64, but no X.509 encoded key
		final Exception exception = assertThrows(Exception.class, () -> new DomainKey(tagsWith('p', "AAAAAAAA")));
		assertTrue(exception.getMessage().contains("couldn't be decoded"));

		final Exception invalidBase64 = assertThrows(Exception.class, () -> new DomainKey(tagsWith('p', "#no base64#")));
		assertTrue(invalidBase64.getMessage().contains("couldn't be read"));
	}

	@Test
	public void testPublicKeyWithWhitespace() throws Exception {
		// Long keys are often split into several strings of the DNS TXT record
		final String splitKey = publicKeyBase64.substring(0, 50) + " \t" + publicKeyBase64.substring(50, 120) + "\r\n " + publicKeyBase64.substring(120);
		assertEquals(new DomainKey(minimalTags()).getPublicKey(), new DomainKey(tagsWith('p', splitKey)).getPublicKey());
	}

	@Test
	public void testTagsAreUnmodifiable() throws Exception {
		final DomainKey domainKey = new DomainKey(minimalTags());
		assertThrows(UnsupportedOperationException.class, () -> domainKey.getTags().put('x', "y"));
	}

	@Test
	public void testToString() throws Exception {
		final String text = new DomainKey(tagsWith('k', "rsa")).toString();
		assertTrue(text.startsWith("DomainKey [timestamp="));
		assertTrue(text.contains("k=rsa"));
	}

	@Test
	public void testGranularityWithSpecialCharacters() throws Exception {
		// Regex special characters in g= are matched literally
		final DomainKey domainKey = new DomainKey(tagsWith('g', "a.b*+c"));
		assertTrue(domainKey.getGranularity().matcher("a.b+c").matches());
		assertTrue(domainKey.getGranularity().matcher("a.bxyz+c").matches());
		assertTrue(!domainKey.getGranularity().matcher("axb+c").matches());
		assertTrue(!domainKey.getGranularity().matcher("a.bc").matches());
	}

	@Test
	public void testCheckWithoutIdentity() throws Exception {
		new DomainKey(minimalTags()).check(null, privateKey);

		// Without identity the local part is empty, which does not match a granularity requiring a prefix
		final DomainKey restrictedKey = new DomainKey(tagsWith('g', "user*"));
		final Exception exception = assertThrows(Exception.class, () -> restrictedKey.check(null, privateKey));
		assertTrue(exception.getMessage().contains("Incompatible identity"));
	}

	@Test
	public void testCheckWithInvalidIdentity() throws Exception {
		final DomainKey domainKey = new DomainKey(minimalTags());
		final Exception exception = assertThrows(Exception.class, () -> domainKey.check("no-at-sign", privateKey));
		assertTrue(exception.getMessage().contains("Invalid identity"));
	}

	@Test
	public void testCheckWithNonRsaPrivateKey() throws Exception {
		final KeyPairGenerator ecKeyPairGenerator = KeyPairGenerator.getInstance("EC");
		ecKeyPairGenerator.initialize(256);
		final PrivateKey ecPrivateKey = ecKeyPairGenerator.generateKeyPair().getPrivate();

		final DomainKey domainKey = new DomainKey(minimalTags());
		final Exception exception = assertThrows(Exception.class, () -> domainKey.check("user@example.com", ecPrivateKey));
		assertTrue(exception.getMessage().contains("Performing cryptography failed"));
	}
}

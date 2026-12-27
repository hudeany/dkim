package de.soderer.dkim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import de.soderer.dkim.DkimUtilities.DomainAlignment;
import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;

/**
 * Tests of signatures with Ed25519 keys (RFC 8463) and of messages with several signatures.
 */
@SuppressWarnings("static-method")
public class DkimEd25519Test {
	private static final String DOMAIN = "ed25519-test.example.com";
	private static final String RSA_SELECTOR = "rsa";
	private static final String ED25519_SELECTOR = "ed";

	/**
	 * Example of RFC 8463, appendix A: signature "brisbane" with its key record.
	 */
	private static final String RFC_KEY_RECORD = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
	private static final String RFC_MESSAGE = String.join("\r\n",
			"DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;",
			" d=football.example.com; i=@football.example.com;",
			" q=dns/txt; s=brisbane; t=1528637909; h=from : to :",
			" subject : date : message-id : from : subject : date;",
			" bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;",
			" b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus",
			" Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==",
			"From: Joe SixPack <joe@football.example.com>",
			"To: Suzie Q <suzie@shopping.example.net>",
			"Subject: Is dinner ready?",
			"Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)",
			"Message-ID: <20030712040037.46341.5F8J@football.example.com>",
			"",
			"Hi.",
			"",
			"We lost the game.  Are you hungry yet?",
			"",
			"Joe.",
			"");

	private static KeyPair rsaKeyPair;
	private static KeyPair ed25519KeyPair;

	@BeforeAll
	public static void generateKeyPairs() throws Exception {
		rsaKeyPair = createKeyPair("RSA");
		ed25519KeyPair = createKeyPair("Ed25519");
	}

	private static KeyPair createKeyPair(final String algorithm) throws Exception {
		return KeyPairGenerator.getInstance(algorithm).generateKeyPair();
	}

	private static String createKeyRecord(final PublicKey publicKey) {
		final byte[] encodedKey = publicKey.getEncoded();
		if ("RSA".equals(publicKey.getAlgorithm())) {
			return "v=DKIM1; k=rsa; p=" + Base64.getEncoder().encodeToString(encodedKey);
		} else {
			// Only the key data itself without ASN.1 header
			return "v=DKIM1; k=ed25519; p=" + Base64.getEncoder().encodeToString(Arrays.copyOfRange(encodedKey, encodedKey.length - 32, encodedKey.length));
		}
	}

	private static DomainKey createDomainKey(final String keyRecord) throws Exception {
		return new DomainKey(DkimUtilities.parseDomainKeyTags(keyRecord));
	}

	private static void publishKeys() throws Exception {
		DkimUtilities.cacheDomainKey(DOMAIN, RSA_SELECTOR, createDomainKey(createKeyRecord(rsaKeyPair.getPublic())));
		DkimUtilities.cacheDomainKey(DOMAIN, ED25519_SELECTOR, createDomainKey(createKeyRecord(ed25519KeyPair.getPublic())));
	}

	private static DkimSignedMessage createMessage() throws Exception {
		final DkimSignedMessage message = new DkimSignedMessage(DkimTestSigner.SESSION, null);
		message.setFrom(new InternetAddress("sender@" + DOMAIN));
		message.setRecipients(Message.RecipientType.TO, InternetAddress.parse("recipient@example.org"));
		message.setSubject("Test \u00e4\u00f6\u00fc", "UTF-8");
		message.setText("Body with  blanks and \u00e4\u00f6\u00fc\r\n\r\n", "UTF-8");
		return message;
	}

	private static String write(final DkimSignedMessage message) throws Exception {
		final ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
		message.writeTo(outputStream);
		return new String(outputStream.toByteArray(), StandardCharsets.ISO_8859_1);
	}

	private static DkimVerificationResult verify(final String messageText) throws Exception {
		return DkimUtilities.verifyDkimSignatures(new MimeMessage(DkimTestSigner.SESSION, new ByteArrayInputStream(messageText.getBytes(StandardCharsets.ISO_8859_1))), DomainAlignment.FROM);
	}

	private static List<String> getAlgorithms(final String messageText) {
		return Pattern.compile("a=([a-z0-9-]+);").matcher(messageText).results().map(result -> result.group(1)).collect(Collectors.toList());
	}

	@Test
	public void testExampleOfRfc8463() throws Exception {
		DkimUtilities.cacheDomainKey("football.example.com", "brisbane", createDomainKey(RFC_KEY_RECORD));
		final DkimVerificationResult result = verify(RFC_MESSAGE);
		assertNull(result.getSignatureResults().get(0).getErrorMessage());
		assertTrue(result.isValid());
		assertFalse(verify(RFC_MESSAGE.replace("Is dinner ready", "Is lunch ready")).isValid());
		assertFalse(verify(RFC_MESSAGE.replace("lost", "won")).isValid());
	}

	@Test
	public void testSignAndVerify() throws Exception {
		publishKeys();
		for (final boolean relaxed : new boolean[] { true, false }) {
			final String messageText = write(createMessage().withCanonicalization(relaxed, relaxed).withDkimKeyData(DOMAIN, ED25519_SELECTOR, ed25519KeyPair.getPrivate(), "sender@" + DOMAIN));
			assertEquals(List.of("ed25519-sha256"), getAlgorithms(messageText));
			assertTrue(verify(messageText).isValid());
			assertFalse(verify(messageText.replace("recipient@", "other@")).isValid());
		}
	}

	@Test
	public void testTwoSignatures() throws Exception {
		publishKeys();
		final String messageText = write(createMessage()
				.withDkimKeyData(DOMAIN, RSA_SELECTOR, rsaKeyPair.getPrivate(), null)
				.withAdditionalDkimKeyData(DOMAIN, ED25519_SELECTOR, ed25519KeyPair.getPrivate(), null));
		assertEquals(List.of("rsa-sha256", "ed25519-sha256"), getAlgorithms(messageText));

		final DkimVerificationResult result = verify(messageText);
		assertEquals(2, result.getSignatureResults().size());
		assertTrue(result.getSignatureResults().stream().allMatch(DkimSignatureResult::isValid));

		// Receivers without support of one algorithm still accept the message because of the other signature
		assertTrue(verify(messageText.replace("a=ed25519-sha256", "a=unknown-sha256")).isValid());
	}

	@Test
	public void testSetReplacesAllSignatures() throws Exception {
		final DkimSignedMessage message = createMessage();
		message.addDkimKeyData(DOMAIN, RSA_SELECTOR, rsaKeyPair.getPrivate(), null);
		message.addDkimKeyData(DOMAIN, ED25519_SELECTOR, ed25519KeyPair.getPrivate(), null);
		// Invalid data leaves the previous data unchanged
		assertThrows(Exception.class, () -> message.setDkimKeyData(DOMAIN, "", rsaKeyPair.getPrivate(), null));
		assertEquals(2, getAlgorithms(write(message)).size());
		message.setDkimKeyData(DOMAIN, ED25519_SELECTOR, ed25519KeyPair.getPrivate(), null);
		assertEquals(List.of("ed25519-sha256"), getAlgorithms(write(message)));
	}

	@Test
	public void testSelectorMustBeUnique() throws Exception {
		final DkimSignedMessage message = createMessage().withDkimKeyData(DOMAIN, RSA_SELECTOR, rsaKeyPair.getPrivate(), null);
		assertThrows(Exception.class, () -> message.addDkimKeyData(DOMAIN.toUpperCase(), "RSA", ed25519KeyPair.getPrivate(), null));
		message.addDkimKeyData("other.example.com", RSA_SELECTOR, ed25519KeyPair.getPrivate(), null);
		assertEquals(2, getAlgorithms(write(message)).size());
	}

	@Test
	public void testNothingIsWrittenIfASignatureFails() throws Exception {
		final PrivateKey damagedKey = new TestKey("Ed25519", new byte[] { 1, 2, 3 });
		final DkimSignedMessage message = createMessage().withDkimKeyData(DOMAIN, RSA_SELECTOR, rsaKeyPair.getPrivate(), null).withAdditionalDkimKeyData(DOMAIN, ED25519_SELECTOR, damagedKey, null);
		final ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
		assertThrows(MessagingException.class, () -> message.writeTo(outputStream));
		assertEquals(0, outputStream.size());

		// Key of a hardware module, which gives no access to the key data and is not known to the JDK
		message.setDkimKeyData(DOMAIN, ED25519_SELECTOR, new TestKey("Ed25519", null), null);
		assertThrows(MessagingException.class, () -> message.writeTo(outputStream));
	}

	@Test
	public void testUnsupportedPrivateKeys() throws Exception {
		for (final String algorithm : List.of("EC", "Ed448", "DSA")) {
			final PrivateKey privateKey = createKeyPair(algorithm).getPrivate();
			final Exception exception = assertThrows(Exception.class, () -> createMessage().setDkimKeyData(DOMAIN, "s1", privateKey, null));
			assertTrue(exception.getMessage().contains("not supported"));
		}
	}

	@Test
	public void testAlgorithmMustMatchKeyType() throws Exception {
		final String messageText = write(createMessage().withDkimKeyData(DOMAIN, "mixed", ed25519KeyPair.getPrivate(), null));
		DkimUtilities.cacheDomainKey(DOMAIN, "mixed", createDomainKey(createKeyRecord(rsaKeyPair.getPublic())));
		assertTrue(verify(messageText).getErrorMessage().contains("does not match the type 'rsa'"));
	}

	@Test
	public void testInvalidSignatureValue() throws Exception {
		publishKeys();
		final String messageText = write(createMessage().withDkimKeyData(DOMAIN, ED25519_SELECTOR, ed25519KeyPair.getPrivate(), null));
		final Matcher matcher = Pattern.compile("(?s)(\\sb=)(.*?)(\r\n[A-Z])").matcher(messageText);
		assertTrue(matcher.find());
		// Too short signature
		assertFalse(verify(matcher.replaceFirst("$1AAAA$3")).isValid());
	}

	@Test
	public void testDomainKey() throws Exception {
		final DomainKey domainKey = createDomainKey(createKeyRecord(ed25519KeyPair.getPublic()));
		assertSame(DkimAlgorithm.ED25519_SHA256, domainKey.getAlgorithm());
		assertEquals(ed25519KeyPair.getPublic(), domainKey.getPublicKey());
		domainKey.check(null, ed25519KeyPair.getPrivate());
		assertThrows(Exception.class, () -> domainKey.check(null, createKeyPair("Ed25519").getPrivate()));
		assertTrue(assertThrows(Exception.class, () -> domainKey.check(null, rsaKeyPair.getPrivate())).getMessage().contains("private key type is rsa"));

		assertSame(DkimAlgorithm.RSA_SHA256, createDomainKey("p=" + createKeyRecord(rsaKeyPair.getPublic()).split("p=")[1]).getAlgorithm());
	}

	@Test
	public void testInvalidKeyRecords() {
		final String encodedKey = Base64.getEncoder().encodeToString(ed25519KeyPair.getPublic().getEncoded());
		// Common mistake: the key with its ASN.1 header, as written by OpenSSL
		assertTrue(assertThrows(Exception.class, () -> createDomainKey("k=ed25519; p=" + encodedKey)).getMessage().contains("invalid length of 44 bytes"));
		assertThrows(Exception.class, () -> createDomainKey("k=ed25519; p=***"));
		assertThrows(Exception.class, () -> createDomainKey("k=ed25519; p="));
		assertThrows(Exception.class, () -> createDomainKey("k=ed448; p=" + encodedKey));
	}

	@Test
	public void testAlgorithmLookup() {
		assertSame(DkimAlgorithm.RSA_SHA256, DkimAlgorithm.getByCode("RSA-SHA256"));
		assertNull(DkimAlgorithm.getByCode("rsa-sha1"));
		assertNull(DkimAlgorithm.getByCode(null));
		assertSame(DkimAlgorithm.ED25519_SHA256, DkimAlgorithm.getByKeyType("Ed25519"));
		assertNull(DkimAlgorithm.getByKeyType("dsa"));
		assertSame(DkimAlgorithm.ED25519_SHA256, DkimAlgorithm.getByKey(ed25519KeyPair.getPublic()));
		assertNull(DkimAlgorithm.getByKey(new TestKey("EdDSA", null)));
		assertNull(DkimAlgorithm.getByKey((Key) null));
		assertEquals(Map.of("rsa-sha256", "rsa", "ed25519-sha256", "ed25519"), Map.of(DkimAlgorithm.RSA_SHA256.getCode(), DkimAlgorithm.RSA_SHA256.getKeyType(), DkimAlgorithm.ED25519_SHA256.getCode(), DkimAlgorithm.ED25519_SHA256.getKeyType()));
	}

	/**
	 * Private key with arbitrary data.
	 */
	private static final class TestKey implements PrivateKey {
		private static final long serialVersionUID = 1L;

		private final String algorithm;
		private final byte[] encodedKey;

		private TestKey(final String algorithm, final byte[] encodedKey) {
			this.algorithm = algorithm;
			this.encodedKey = encodedKey;
		}

		@Override
		public String getAlgorithm() {
			return algorithm;
		}

		@Override
		public String getFormat() {
			return "PKCS#8";
		}

		@Override
		public byte[] getEncoded() {
			return encodedKey;
		}
	}
}

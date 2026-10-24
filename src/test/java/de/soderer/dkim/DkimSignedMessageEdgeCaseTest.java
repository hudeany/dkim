package de.soderer.dkim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import jakarta.mail.Session;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import jakarta.mail.util.SharedByteArrayInputStream;

/**
 * Additional tests of {@link DkimSignedMessage}: parameter validation, fluent setters, re-signing, messages loaded from data and signing errors.
 * Every signed message is verified with {@link DkimUtilities}.
 */
@SuppressWarnings("static-method")
public class DkimSignedMessageEdgeCaseTest {
	private static final Session SESSION = Session.getInstance(new Properties());
	private static final String DOMAIN = "edge.example.org";
	private static final String SELECTOR = "sel";

	private static RSAPrivateKey privateKey;

	@BeforeAll
	public static void setUp() throws Exception {
		final KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
		keyPairGenerator.initialize(2048);
		final KeyPair keyPair = keyPairGenerator.generateKeyPair();
		privateKey = (RSAPrivateKey) keyPair.getPrivate();

		final Map<Character, String> tags = new HashMap<>();
		tags.put('v', "DKIM1");
		tags.put('p', Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()));
		DkimUtilities.cacheDomainKey(DOMAIN, SELECTOR, new DomainKey(tags));
	}

	private static DkimSignedMessage createMessage() throws Exception {
		final DkimSignedMessage message = new DkimSignedMessage(SESSION, "<edge@" + DOMAIN + ">");
		message.setFrom(new InternetAddress("sender@" + DOMAIN));
		message.setRecipients(Message.RecipientType.TO, new InternetAddress[] { new InternetAddress("recipient@example.com") });
		message.setSubject("Edge case test");
		message.setText("Body text\r\n", "UTF-8");
		return message;
	}

	private static byte[] write(final MimeMessage message) throws Exception {
		final ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
		message.writeTo(outputStream, null);
		return outputStream.toByteArray();
	}

	private static MimeMessage receive(final byte[] messageData) throws Exception {
		return new MimeMessage(SESSION, new ByteArrayInputStream(messageData));
	}

	// ---- Validation of the key data ----

	@Test
	public void testHeaderInjectionCharactersAreRejected() throws Exception {
		final DkimSignedMessage message = createMessage();
		for (final String invalidValue : new String[] { "a\rb", "a\nb", "a;b" }) {
			final Exception domainException = assertThrows(Exception.class, () -> message.setDkimKeyData(invalidValue, SELECTOR, privateKey, null));
			assertTrue(domainException.getMessage().contains("domain contains invalid characters"));
			final Exception selectorException = assertThrows(Exception.class, () -> message.setDkimKeyData(DOMAIN, invalidValue, privateKey, null));
			assertTrue(selectorException.getMessage().contains("selector contains invalid characters"));
		}
	}

	@Test
	public void testNullDomainAndSelectorAreRejected() throws Exception {
		final DkimSignedMessage message = createMessage();
		assertThrows(Exception.class, () -> message.setDkimKeyData(null, SELECTOR, privateKey, null));
		assertThrows(Exception.class, () -> message.setDkimKeyData(DOMAIN, null, privateKey, null));
	}

	@Test
	public void testIdentityValidation() throws Exception {
		final DkimSignedMessage message = createMessage();
		final Exception withoutAt = assertThrows(Exception.class, () -> message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, "user." + DOMAIN));
		assertTrue(withoutAt.getMessage().contains("must contain '@'"));

		final Exception suffixDomain = assertThrows(Exception.class, () -> message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, "user@evil" + DOMAIN));
		assertTrue(suffixDomain.getMessage().contains("is not the signing domain"));

		// Same domain (case insensitive) and subdomains are allowed
		message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, "user@" + DOMAIN.toUpperCase());
		message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, "@mail." + DOMAIN);
	}

	@Test
	public void testInvalidKeyDataDoesNotChangeExistingKeyData() throws Exception {
		final DkimSignedMessage message = createMessage();
		message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, null);
		assertThrows(Exception.class, () -> message.setDkimKeyData("other.example.org", SELECTOR, privateKey, "user@" + DOMAIN));
		// The message is still signed with the valid key data set before
		assertEquals(Boolean.TRUE, DkimUtilities.verifyDkimSignature(receive(write(message))));
	}

	// ---- Fluent setters ----

	@Test
	public void testFluentSetters() throws Exception {
		final DkimSignedMessage message = createMessage();
		assertSame(message, message.withDkimKeyData(DOMAIN, SELECTOR, privateKey, "news@mail." + DOMAIN));
		assertSame(message, message.withCanonicalization(false, true));
		assertSame(message, message.withExcludedHeaders("Subject", "To"));

		final String messageText = new String(write(message), StandardCharsets.UTF_8);
		assertTrue(messageText.contains("c=simple/relaxed;"));
		assertTrue(messageText.contains("i=news@mail." + DOMAIN + ";"));

		final MimeMessage receivedMessage = receive(messageText.getBytes(StandardCharsets.UTF_8));
		assertEquals(Boolean.TRUE, DkimUtilities.verifyDkimSignature(receivedMessage));
		// Excluded headers may be changed
		receivedMessage.setHeader("Subject", "Changed subject");
		receivedMessage.setHeader("To", "other@example.com");
		assertEquals(Boolean.TRUE, DkimUtilities.verifyDkimSignature(receivedMessage));
	}

	@Test
	public void testFluentKeyDataValidation() throws Exception {
		final DkimSignedMessage message = createMessage();
		assertThrows(Exception.class, () -> message.withDkimKeyData("", SELECTOR, privateKey, null));
	}

	@Test
	public void testExcludedHeadersWithNullValues() throws Exception {
		final DkimSignedMessage message = createMessage();
		message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, null);
		message.setExcludedHeaders((String[]) null);
		message.setExcludedHeaders(null, " SUBJECT ");

		final MimeMessage receivedMessage = receive(write(message));
		assertEquals(Boolean.TRUE, DkimUtilities.verifyDkimSignature(receivedMessage));
		receivedMessage.setHeader("Subject", "Changed subject");
		assertEquals(Boolean.TRUE, DkimUtilities.verifyDkimSignature(receivedMessage));
	}

	@Test
	public void testExcludingFromHeaderFailsOnWrite() throws Exception {
		final DkimSignedMessage message = createMessage();
		message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, null);
		message.setExcludedHeaders("from");
		final MessagingException exception = assertThrows(MessagingException.class, () -> write(message));
		assertTrue(exception.getMessage().contains("from"));
	}

	// ---- Header output ----

	@Test
	public void testDkimSignatureIsFirstHeaderAndLinesAreFolded() throws Exception {
		final DkimSignedMessage message = createMessage();
		message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, null);
		final String messageText = new String(write(message), StandardCharsets.UTF_8);
		assertTrue(messageText.startsWith("DKIM-Signature: v=1; a=rsa-sha256;"));

		// The DKIM-Signature header consists of the first line and its continuation lines
		final String[] headerLines = messageText.substring(0, messageText.indexOf("\r\n\r\n")).split("\r\n");
		int dkimHeaderLineCount = 1;
		while (headerLines[dkimHeaderLineCount].startsWith("\t") || headerLines[dkimHeaderLineCount].startsWith(" ")) {
			dkimHeaderLineCount++;
		}
		assertTrue(dkimHeaderLineCount > 2);
		for (int i = 0; i < dkimHeaderLineCount; i++) {
			assertTrue(headerLines[i].length() <= 80, "Line too long: " + headerLines[i]);
		}
	}

	@Test
	public void testExistingDkimSignatureIsNotSigned() throws Exception {
		// A message, which already has a DKIM signature (e.g. forwarded by a mailing list), is signed again
		final DkimSignedMessage message = createMessage();
		message.addHeader("DKIM-Signature", "v=1; a=rsa-sha256; d=" + DOMAIN + "; s=" + SELECTOR + "; h=from; bh=AAAA; b=AAAA");
		message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, null);
		final byte[] messageData = write(message);

		final String messageText = new String(messageData, StandardCharsets.UTF_8);
		final String headerBlock = messageText.substring(0, messageText.indexOf("\r\n\r\n"));
		final int dkimHeaderNamesStart = headerBlock.indexOf("h=") + 2;
		final String signedHeaderNames = headerBlock.substring(dkimHeaderNamesStart, headerBlock.indexOf(';', dkimHeaderNamesStart));
		assertFalse(signedHeaderNames.toLowerCase().contains("dkim-signature"), signedHeaderNames);

		final DkimVerificationResult result = DkimUtilities.verifyDkimSignatures(receive(messageData), DkimUtilities.DomainAlignment.FROM);
		assertEquals(2, result.getSignatureResults().size());
		assertTrue(result.getSignatureResults().get(0).isAligned());
		assertFalse(result.getSignatureResults().get(1).isValid());
		assertTrue(result.isValid());
	}

	@Test
	public void testGivenSentDateIsSigned() throws Exception {
		final DkimSignedMessage message = createMessage();
		final Date sentDate = new Date(1_700_000_000_000L);
		message.setSentDate(sentDate);
		message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, null);
		final MimeMessage receivedMessage = receive(write(message));
		assertEquals(sentDate, receivedMessage.getSentDate());
		assertEquals(Boolean.TRUE, DkimUtilities.verifyDkimSignature(receivedMessage));
	}

	// ---- Messages loaded from data ----

	/**
	 * DkimSignedMessage, which is loaded from existing message data (e.g. a stored message, which is signed before it is sent).
	 */
	private static final class LoadedDkimSignedMessage extends DkimSignedMessage {
		LoadedDkimSignedMessage(final InputStream inputStream) throws MessagingException {
			super(SESSION, null);
			parse(inputStream);
			// Data loaded from a stream is treated as saved and unmodified, like in MimeMessage(Session, InputStream)
			saved = true;
		}
	}

	private static String loadedMessageText(final boolean withDate) {
		return "From: sender@" + DOMAIN + "\r\n"
				+ "To: recipient@example.com\r\n"
				+ "Subject: Loaded message\r\n"
				+ (withDate ? "Date: Tue, 06 Oct 2026 12:00:00 +0000\r\n" : "")
				+ "Message-ID: <loaded@" + DOMAIN + ">\r\n"
				+ "MIME-Version: 1.0\r\n"
				+ "Content-Type: text/plain; charset=ISO-8859-1\r\n"
				+ "Content-Transfer-Encoding: quoted-printable\r\n"
				+ "\r\n"
				+ "Gr=FC=DFe aus M=FCnchen  \r\n"
				+ "\r\n";
	}

	@Test
	public void testLoadedMessageWithByteContent() throws Exception {
		final LoadedDkimSignedMessage message = new LoadedDkimSignedMessage(new ByteArrayInputStream(loadedMessageText(true).getBytes(StandardCharsets.ISO_8859_1)));
		message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, null);
		final byte[] messageData = write(message);

		// The transfer encoded body is written unchanged
		assertTrue(new String(messageData, StandardCharsets.ISO_8859_1).contains("Gr=FC=DFe aus M=FCnchen  \r\n"));
		assertEquals(Boolean.TRUE, DkimUtilities.verifyDkimSignature(receive(messageData)));
	}

	@Test
	public void testLoadedMessageWithStreamContentAndWithoutDate() throws Exception {
		final LoadedDkimSignedMessage message = new LoadedDkimSignedMessage(new SharedByteArrayInputStream(loadedMessageText(false).getBytes(StandardCharsets.ISO_8859_1)));
		message.setDkimKeyData(DOMAIN, SELECTOR, privateKey, null);
		message.setCanonicalization(false, false);
		final MimeMessage receivedMessage = receive(write(message));

		// The missing Date header is added before signing
		assertNotNull(receivedMessage.getSentDate());
		assertEquals(Boolean.TRUE, DkimUtilities.verifyDkimSignature(receivedMessage));
		assertTrue(((String) receivedMessage.getContent()).startsWith("Gr\u00fc\u00dfe aus M\u00fcnchen"));
	}

	// ---- Signing errors ----

	@Test
	public void testInvalidPrivateKeyFailsOnWrite() throws Exception {
		final DkimSignedMessage message = createMessage();
		message.setDkimKeyData(DOMAIN, SELECTOR, new TinyRsaPrivateKey(), null);
		final MessagingException exception = assertThrows(MessagingException.class, () -> write(message));
		assertTrue(exception.getMessage().contains("Invalid private key"), exception.getMessage());
	}

	/**
	 * RSA private key with a modulus, which is far too small, so that the signature algorithm rejects it.
	 */
	private static final class TinyRsaPrivateKey implements RSAPrivateKey {
		private static final long serialVersionUID = 1L;

		@Override
		public BigInteger getPrivateExponent() {
			return BigInteger.valueOf(3);
		}

		@Override
		public String getAlgorithm() {
			return "RSA";
		}

		@Override
		public String getFormat() {
			return null;
		}

		@Override
		public byte[] getEncoded() {
			return null;
		}

		@Override
		public BigInteger getModulus() {
			return BigInteger.valueOf(15);
		}
	}
}

package de.soderer.dkim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jakarta.mail.internet.MimeMessage;

/**
 * Tests of the verification paths of {@link DkimUtilities#verifyDkimSignatures(jakarta.mail.Message, DkimUtilities.DomainAlignment)}:
 * validation of the signature tags, optional tags (i=, x=, l=, c=), key flags, domain alignment and generic (non MIME) messages.
 * The signatures are created by {@link DkimTestSigner}, the public keys are put into the DomainKey cache, so no DNS lookup is needed.
 */
@SuppressWarnings("static-method")
public class DkimVerificationTest {
	private static final String DOMAIN = "signer.example.org";
	private static final String SELECTOR = "test";
	/** Selector of a key with flag t=s (no subdomains in i=) */
	private static final String STRICT_SELECTOR = "strict";
	private static final String FROM_ADDRESS = "sender@" + DOMAIN;
	private static final String BODY = "Hello World\r\n  indented   line  \r\n\r\n\r\n";
	private static final String SIGNED_HEADERS = "from:to:subject:date:message-id";

	private static DkimTestSigner signer;

	@BeforeAll
	public static void setUp() throws Exception {
		final KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
		keyPairGenerator.initialize(2048);
		final KeyPair keyPair = keyPairGenerator.generateKeyPair();
		signer = new DkimTestSigner((RSAPrivateKey) keyPair.getPrivate());

		final String publicKeyBase64 = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
		DkimUtilities.cacheDomainKey(DOMAIN, SELECTOR, createDomainKey(publicKeyBase64, null));
		DkimUtilities.cacheDomainKey(DOMAIN, STRICT_SELECTOR, createDomainKey(publicKeyBase64, "y : s"));
	}

	private static DomainKey createDomainKey(final String publicKeyBase64, final String flags) throws Exception {
		final Map<Character, String> tags = new HashMap<>();
		tags.put('v', "DKIM1");
		tags.put('k', "rsa");
		tags.put('p', publicKeyBase64);
		if (flags != null) {
			tags.put('t', flags);
		}
		return new DomainKey(tags);
	}

	private static LinkedHashMap<String, String> tags(final String canonicalization) {
		return DkimTestSigner.defaultTags(DOMAIN, SELECTOR, canonicalization, SIGNED_HEADERS);
	}

	private static DkimSignatureResult verifySingle(final MimeMessage message) throws Exception {
		final DkimVerificationResult result = DkimUtilities.verifyDkimSignatures(message, DkimUtilities.DomainAlignment.FROM);
		assertTrue(result.isSigned());
		assertEquals(1, result.getSignatureResults().size());
		return result.getSignatureResults().get(0);
	}

	private static DkimSignatureResult verifySigned(final Map<String, String> signatureTags) throws Exception {
		return verifySingle(signer.createSignedMessage(DkimTestSigner.standardHeaderLines(FROM_ADDRESS), BODY, signatureTags));
	}

	/**
	 * Verifies a message with a DKIM-Signature header, which is not signed at all (for tests failing before the signature check)
	 */
	private static DkimSignatureResult verifyUnsignedHeader(final String dkimSignatureValue) throws Exception {
		return verifySingle(DkimTestSigner.toMessage("DKIM-Signature: " + dkimSignatureValue, DkimTestSigner.standardHeaderLines(FROM_ADDRESS), BODY));
	}

	private static void assertInvalid(final DkimSignatureResult result, final String expectedErrorPart) {
		assertFalse(result.isValid(), String.valueOf(result));
		assertFalse(result.isAligned(), String.valueOf(result));
		assertTrue(result.getErrorMessage().contains(expectedErrorPart), "Expected '" + expectedErrorPart + "' in: " + result.getErrorMessage());
	}

	private static void assertValid(final DkimSignatureResult result) {
		assertTrue(result.isValid(), String.valueOf(result));
		assertTrue(result.isAligned(), String.valueOf(result));
		assertNull(result.getErrorMessage());
	}

	// ---- Valid signatures with all canonicalization variants ----

	@Test
	public void testAllCanonicalizationVariantsAreVerified() throws Exception {
		for (final String canonicalization : new String[] { "simple/simple", "simple/relaxed", "relaxed/simple", "relaxed/relaxed", "RELAXED/RELAXED" }) {
			final DkimSignatureResult result = verifySigned(tags(canonicalization));
			assertValid(result);
			assertEquals(DOMAIN, result.getDomain());
			assertEquals(SELECTOR, result.getSelector());
		}
	}

	@Test
	public void testMissingCanonicalizationDefaultsToSimpleSimple() throws Exception {
		assertValid(verifySigned(tags(null)));
	}

	@Test
	public void testSingleCanonicalizationValueIsUsedForHeaderOnly() throws Exception {
		// "c=relaxed" means relaxed header and simple body canonicalization
		final LinkedHashMap<String, String> signatureTags = tags("relaxed");
		assertValid(verifySigned(signatureTags));

		// The body is canonicalized "simple", so changing whitespace in the body breaks the signature
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, signatureTags);
		assertInvalid(verifySingle(DkimTestSigner.toMessage(signatureHeaderLine, headerLines, BODY.replace("indented   line", "indented line"))), "mode 'simple'");
	}

	@Test
	public void testRelaxedBodyToleratesWhitespaceChanges() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, tags("relaxed/relaxed"));
		assertValid(verifySingle(DkimTestSigner.toMessage(signatureHeaderLine, headerLines, BODY.replace("indented   line  ", "indented line"))));
	}

	@Test
	public void testInvalidCanonicalizationValues() throws Exception {
		assertInvalid(verifySigned(tags("relaxed/simple/simple")), "invalid canonicalization(c) value");
		assertInvalid(verifySigned(tags("nofws/simple")), "invalid canonicalization(c) value");
		assertInvalid(verifySigned(tags("simple/nofws")), "invalid canonicalization(c) value");
	}

	// ---- Mandatory tags ----

	@Test
	public void testMissingOrUnknownVersion() throws Exception {
		final LinkedHashMap<String, String> withoutVersion = tags("relaxed/relaxed");
		withoutVersion.remove("v");
		assertInvalid(verifySigned(withoutVersion), "missing the mandatory version(v)");

		final LinkedHashMap<String, String> unknownVersion = tags("relaxed/relaxed");
		unknownVersion.put("v", "2");
		assertInvalid(verifySigned(unknownVersion), "unknown version(v) value: 2");
	}

	@Test
	public void testMissingOrUnsupportedAlgorithm() throws Exception {
		final LinkedHashMap<String, String> withoutAlgorithm = tags("relaxed/relaxed");
		withoutAlgorithm.remove("a");
		assertInvalid(verifySigned(withoutAlgorithm), "missing the mandatory algorithm(a)");

		final LinkedHashMap<String, String> sha1 = tags("relaxed/relaxed");
		sha1.put("a", "rsa-sha1");
		assertInvalid(verifySigned(sha1), "unsupported algorithm: rsa-sha1");
	}

	@Test
	public void testAlgorithmIsCaseInsensitive() throws Exception {
		final LinkedHashMap<String, String> signatureTags = tags("relaxed/relaxed");
		signatureTags.put("a", "RSA-SHA256");
		assertValid(verifySigned(signatureTags));
	}

	@Test
	public void testMissingDomainAndSelector() throws Exception {
		final LinkedHashMap<String, String> withoutDomain = tags("relaxed/relaxed");
		withoutDomain.remove("d");
		final DkimSignatureResult domainResult = verifySigned(withoutDomain);
		assertInvalid(domainResult, "missing the mandatory domain(d)");
		assertNull(domainResult.getDomain());
		assertEquals(SELECTOR, domainResult.getSelector());

		final LinkedHashMap<String, String> withoutSelector = tags("relaxed/relaxed");
		withoutSelector.remove("s");
		final DkimSignatureResult selectorResult = verifySigned(withoutSelector);
		assertInvalid(selectorResult, "missing the mandatory selector(s)");
		assertEquals(DOMAIN, selectorResult.getDomain());
		assertNull(selectorResult.getSelector());
	}

	@Test
	public void testMissingHeaderList() throws Exception {
		final LinkedHashMap<String, String> withoutHeaders = tags("relaxed/relaxed");
		withoutHeaders.remove("h");
		assertInvalid(verifySigned(withoutHeaders), "missing the mandatory headersIncludedInSignature(h)");
	}

	@Test
	public void testMissingBodyHashAndSignature() throws Exception {
		assertInvalid(verifyUnsignedHeader("v=1; a=rsa-sha256; d=" + DOMAIN + "; s=" + SELECTOR + "; h=from; b=abc"), "missing the mandatory bodyHash(bh)");
		assertInvalid(verifyUnsignedHeader("v=1; a=rsa-sha256; d=" + DOMAIN + "; s=" + SELECTOR + "; h=from; bh=abc; b="), "missing the mandatory dkimSignatureBytes(b)");
		assertInvalid(verifyUnsignedHeader("v=1; a=rsa-sha256; d=" + DOMAIN + "; s=" + SELECTOR + "; h=from; bh=abc"), "missing the mandatory dkimSignatureBytes(b)");
	}

	@Test
	public void testMalformedTagList() throws Exception {
		final DkimSignatureResult withoutEquals = verifyUnsignedHeader("v=1; a=rsa-sha256; garbage; d=" + DOMAIN);
		assertInvalid(withoutEquals, "Invalid DKIM signature tag: garbage");
		// The tags could not be parsed, so domain and selector are unknown
		assertNull(withoutEquals.getDomain());
		assertNull(withoutEquals.getSelector());

		assertInvalid(verifyUnsignedHeader("v=1; d=" + DOMAIN + "; d=other.example.org"), "Duplicate DKIM signature tag: d");
	}

	@Test
	public void testFoldedTagValuesAreUnfolded() throws Exception {
		// Whitespace and folding inside tag names and the values of h=, bh= and b= is ignored
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, tags("relaxed/relaxed"));
		// Fold at the tag separators (relaxed canonicalization turns the folding into the original single space) and inside the b= value
		final int signatureValueIndex = signatureHeaderLine.lastIndexOf("; b=") + 4;
		final String signatureValue = signatureHeaderLine.substring(signatureValueIndex);
		final String foldedHeaderLine = signatureHeaderLine.substring(0, signatureValueIndex).replace("; ", ";\r\n\t") + "\r\n " + signatureValue.substring(0, 40) + "\r\n " + signatureValue.substring(40);
		assertValid(verifySingle(DkimTestSigner.toMessage(foldedHeaderLine, headerLines, BODY)));
	}

	// ---- Hashes and signature data ----

	@Test
	public void testBodyHashMismatch() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, tags("relaxed/relaxed"));
		assertInvalid(verifySingle(DkimTestSigner.toMessage(signatureHeaderLine, headerLines, "Changed body\r\n")), "does not match bodyhash of message");

		final LinkedHashMap<String, String> wrongBodyHash = tags("simple/simple");
		wrongBodyHash.put("bh", Base64.getEncoder().encodeToString(new byte[32]));
		assertInvalid(verifySigned(wrongBodyHash), "in mode 'simple'");
	}

	@Test
	public void testInvalidBase64Signature() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, tags("relaxed/relaxed"));
		final String brokenHeaderLine = signatureHeaderLine.substring(0, signatureHeaderLine.lastIndexOf("; b=") + 4) + "!!!not*base64!!!";
		assertInvalid(verifySingle(DkimTestSigner.toMessage(brokenHeaderLine, headerLines, BODY)), "invalid dkimSignatureBytes(b) value");
	}

	@Test
	public void testWrongSignatureBytes() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, tags("relaxed/relaxed"));
		final String otherSignatureHeaderLine = signatureHeaderLine.substring(0, signatureHeaderLine.lastIndexOf("; b=") + 4) + Base64.getEncoder().encodeToString(new byte[256]);
		assertInvalid(verifySingle(DkimTestSigner.toMessage(otherSignatureHeaderLine, headerLines, BODY)), "does not match the signed header data");
	}

	@Test
	public void testFromHeaderMustBeSigned() throws Exception {
		final LinkedHashMap<String, String> signatureTags = DkimTestSigner.defaultTags(DOMAIN, SELECTOR, "relaxed/relaxed", "to:subject");
		assertInvalid(verifySigned(signatureTags), "Mandatory header 'from' is not included");
	}

	@Test
	public void testOverSignedHeaderNamesAreAllowed() throws Exception {
		// Header names listed more often than they occur (to prevent adding headers later) contribute nothing
		final LinkedHashMap<String, String> signatureTags = DkimTestSigner.defaultTags(DOMAIN, SELECTOR, "relaxed/relaxed", "from:from:subject:subject:reply-to");
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, signatureTags);
		assertValid(verifySingle(DkimTestSigner.toMessage(signatureHeaderLine, headerLines, BODY)));

		// Adding a header, which was over-signed, breaks the signature
		headerLines.add("Reply-To: attacker@evil.example");
		assertInvalid(verifySingle(DkimTestSigner.toMessage(signatureHeaderLine, headerLines, BODY)), "does not match the signed header data");
	}

	@Test
	public void testUnsignedHeaderMayBeChanged() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, DkimTestSigner.defaultTags(DOMAIN, SELECTOR, "relaxed/relaxed", "from:to"));
		headerLines.set(2, "Subject: Changed subject");
		assertValid(verifySingle(DkimTestSigner.toMessage(signatureHeaderLine, headerLines, BODY)));
	}

	// ---- Identity (i=) ----

	@Test
	public void testIdentityInSigningDomainAndSubdomain() throws Exception {
		final LinkedHashMap<String, String> sameDomain = tags("relaxed/relaxed");
		sameDomain.put("i", "user@" + DOMAIN);
		assertValid(verifySigned(sameDomain));

		final LinkedHashMap<String, String> subdomain = tags("relaxed/relaxed");
		subdomain.put("i", "@mail." + DOMAIN.toUpperCase());
		assertValid(verifySigned(subdomain));

		final LinkedHashMap<String, String> quotedPrintable = tags("relaxed/relaxed");
		quotedPrintable.put("i", DkimUtilities.encodeDkimQuotedPrintable("first;last=x@" + DOMAIN));
		assertValid(verifySigned(quotedPrintable));
	}

	@Test
	public void testIdentityWithoutAtSign() throws Exception {
		final LinkedHashMap<String, String> signatureTags = tags("relaxed/relaxed");
		signatureTags.put("i", DOMAIN);
		assertInvalid(verifySigned(signatureTags), "invalid identity(i) value");
	}

	@Test
	public void testIdentityInOtherDomain() throws Exception {
		final LinkedHashMap<String, String> otherDomain = tags("relaxed/relaxed");
		otherDomain.put("i", "user@other.example.org");
		assertInvalid(verifySigned(otherDomain), "is not the signing domain");

		// A domain, which only ends with the same characters, is no subdomain
		final LinkedHashMap<String, String> suffixDomain = tags("relaxed/relaxed");
		suffixDomain.put("i", "user@evil" + DOMAIN);
		assertInvalid(verifySigned(suffixDomain), "is not the signing domain");
	}

	@Test
	public void testInvalidQuotedPrintableIdentity() throws Exception {
		final LinkedHashMap<String, String> signatureTags = tags("relaxed/relaxed");
		signatureTags.put("i", "user=ZZ@" + DOMAIN);
		assertInvalid(verifySigned(signatureTags), "Invalid DKIM-Quoted-Printable value");
	}

	@Test
	public void testKeyFlagStrictForbidsSubdomainIdentity() throws Exception {
		final LinkedHashMap<String, String> subdomain = DkimTestSigner.defaultTags(DOMAIN, STRICT_SELECTOR, "relaxed/relaxed", SIGNED_HEADERS);
		subdomain.put("i", "user@mail." + DOMAIN);
		assertInvalid(verifySigned(subdomain), "does not allow subdomains");

		final LinkedHashMap<String, String> sameDomain = DkimTestSigner.defaultTags(DOMAIN, STRICT_SELECTOR, "relaxed/relaxed", SIGNED_HEADERS);
		sameDomain.put("i", "user@" + DOMAIN.toUpperCase());
		assertValid(verifySigned(sameDomain));

		// Without identity the flag has no effect
		assertValid(verifySigned(DkimTestSigner.defaultTags(DOMAIN, STRICT_SELECTOR, "relaxed/relaxed", SIGNED_HEADERS)));
	}

	// ---- Expiration (x=) ----

	@Test
	public void testExpiration() throws Exception {
		final long nowSeconds = System.currentTimeMillis() / 1000L;

		final LinkedHashMap<String, String> future = tags("relaxed/relaxed");
		future.put("x", Long.toString(nowSeconds + 3600));
		assertValid(verifySigned(future));

		final LinkedHashMap<String, String> expired = tags("relaxed/relaxed");
		expired.put("x", Long.toString(nowSeconds - 3600));
		assertInvalid(verifySigned(expired), "has expired");

		final LinkedHashMap<String, String> invalid = tags("relaxed/relaxed");
		invalid.put("x", "tomorrow");
		assertInvalid(verifySigned(invalid), "invalid expiration(x) value: tomorrow");
	}

	// ---- Body length (l=) ----

	@Test
	public void testBodyLengthLimitsTheSignedBody() throws Exception {
		final LinkedHashMap<String, String> signatureTags = tags("simple/simple");
		signatureTags.put("l", "13");
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, signatureTags);
		assertValid(verifySingle(DkimTestSigner.toMessage(signatureHeaderLine, headerLines, BODY)));

		// Content after the signed length is not covered by the signature
		assertValid(verifySingle(DkimTestSigner.toMessage(signatureHeaderLine, headerLines, BODY + "Appended content\r\n")));

		// Content within the signed length is covered
		assertInvalid(verifySingle(DkimTestSigner.toMessage(signatureHeaderLine, headerLines, "Hallo" + BODY.substring(5))), "does not match bodyhash");
	}

	@Test
	public void testBodyLengthZero() throws Exception {
		final LinkedHashMap<String, String> signatureTags = tags("relaxed/relaxed");
		signatureTags.put("l", "0");
		assertValid(verifySigned(signatureTags));
	}

	@Test
	public void testInvalidBodyLengths() throws Exception {
		final LinkedHashMap<String, String> tooLong = tags("relaxed/relaxed");
		tooLong.put("l", "100000");
		assertInvalid(verifySigned(tooLong), "exceeds the body length");

		final LinkedHashMap<String, String> negative = tags("relaxed/relaxed");
		negative.put("l", "-1");
		assertInvalid(verifySigned(negative), "exceeds the body length");

		final LinkedHashMap<String, String> notANumber = tags("relaxed/relaxed");
		notANumber.put("l", "all");
		assertInvalid(verifySigned(notANumber), "invalid body length(l) value: all");
	}

	// ---- Unknown key ----

	@Test
	public void testUnknownTagsAreIgnored() throws Exception {
		final LinkedHashMap<String, String> signatureTags = tags("relaxed/relaxed");
		signatureTags.put("q", "dns/txt");
		signatureTags.put("t", "1791318758");
		signatureTags.put("z", "From:sender@" + DOMAIN);
		signatureTags.put("xyz", "future extension");
		assertValid(verifySigned(signatureTags));
	}

	// ---- Domain alignment ----

	@Test
	public void testAlignmentNoneAcceptsAnyDomain() throws Exception {
		final MimeMessage message = signer.createSignedMessage(DkimTestSigner.standardHeaderLines("sender@unrelated.example.net"), BODY, tags("relaxed/relaxed"));
		assertFalse(DkimUtilities.verifyDkimSignatures(message, DkimUtilities.DomainAlignment.FROM).isValid());
		final DkimVerificationResult result = DkimUtilities.verifyDkimSignatures(message, DkimUtilities.DomainAlignment.NONE);
		assertTrue(result.isValid());
		assertEquals(List.of(DOMAIN), result.getValidDomains());
	}

	@Test
	public void testFromInSubdomainOfSigningDomainIsAligned() throws Exception {
		assertValid(verifySingle(signer.createSignedMessage(DkimTestSigner.standardHeaderLines("sender@news." + DOMAIN), BODY, tags("relaxed/relaxed"))));
	}

	@Test
	public void testAlignmentWithMultipleFromHeaders() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		headerLines.add("From: other@" + DOMAIN);
		final DkimSignatureResult result = verifySingle(signer.createSignedMessage(headerLines, BODY, tags("relaxed/relaxed")));
		assertTrue(result.isValid());
		assertFalse(result.isAligned());
		assertTrue(result.getErrorMessage().contains("Multiple From found"));
	}

	@Test
	public void testAlignmentWithoutFromHeader() throws Exception {
		// "from" is listed in h=, but the message has no From header
		final DkimSignatureResult result = verifySingle(signer.createSignedMessage(DkimTestSigner.standardHeaderLines(null), BODY, tags("relaxed/relaxed")));
		assertTrue(result.isValid());
		assertFalse(result.isAligned());
		assertTrue(result.getErrorMessage().contains("missing the mandatory From header"));
	}

	@Test
	public void testAlignmentWithSeveralFromAddresses() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(null);
		headerLines.add(0, "From: a@" + DOMAIN + ", b@" + DOMAIN);
		final DkimSignatureResult result = verifySingle(signer.createSignedMessage(headerLines, BODY, tags("relaxed/relaxed")));
		assertTrue(result.isValid());
		assertFalse(result.isAligned());
		assertTrue(result.getErrorMessage().contains("Exactly one address expected"));
	}

	@Test
	public void testAlignmentWithUnparseableFromAddress() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(null);
		headerLines.add(0, "From: <<broken@@");
		final DkimSignatureResult result = verifySingle(signer.createSignedMessage(headerLines, BODY, tags("relaxed/relaxed")));
		assertTrue(result.isValid());
		assertFalse(result.isAligned());
		assertTrue(result.getErrorMessage().contains("From header value '<<broken@@' is invalid"));
	}

	@Test
	public void testAlignmentWithInvalidFromDomain() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(null);
		headerLines.add(0, "From: sender@localhost");
		final DkimSignatureResult result = verifySingle(signer.createSignedMessage(headerLines, BODY, tags("relaxed/relaxed")));
		assertTrue(result.isValid());
		assertFalse(result.isAligned());
		assertTrue(result.getErrorMessage().contains("From header value 'sender@localhost' is invalid"));
	}

	@Test
	public void testAlignmentErrorDoesNotHideInvalidSignature() throws Exception {
		// Without From header the alignment cannot be determined, but a broken signature is still reported as invalid
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(null);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, tags("relaxed/relaxed"));
		final DkimSignatureResult result = verifySingle(DkimTestSigner.toMessage(signatureHeaderLine, headerLines, "Changed\r\n"));
		assertInvalid(result, "does not match bodyhash");
	}

	@Test
	public void testVerifyDkimSignatureThrowsWithReasons() throws Exception {
		final LinkedHashMap<String, String> expired = tags("relaxed/relaxed");
		expired.put("x", "1");
		final MimeMessage message = signer.createSignedMessage(DkimTestSigner.standardHeaderLines(FROM_ADDRESS), BODY, expired);
		final Exception exception = assertThrows(Exception.class, () -> DkimUtilities.verifyDkimSignature(message));
		assertTrue(exception.getMessage().contains("has expired"));
		assertEquals(Boolean.FALSE, DkimUtilities.checkDkimSignature(message));
	}

	@Test
	public void testEmptyDkimSignatureHeaderIsIgnored() throws Exception {
		final MimeMessage message = DkimTestSigner.toMessage("DKIM-Signature:   ", DkimTestSigner.standardHeaderLines(FROM_ADDRESS), BODY);
		assertFalse(DkimUtilities.verifyDkimSignatures(message, DkimUtilities.DomainAlignment.FROM).isSigned());
		assertNull(DkimUtilities.verifyDkimSignature(message));
	}

	@Test
	public void testSignatureHeaderNameIsCaseInsensitive() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String signatureHeaderLine = signer.createSignatureHeaderLine(headerLines, BODY, tags("relaxed/relaxed"));
		// Relaxed header canonicalization lowercases the header name, so the signature stays valid
		assertValid(verifySingle(DkimTestSigner.toMessage(signatureHeaderLine.replaceFirst("DKIM-Signature", "dkim-signature"), headerLines, BODY)));
	}

	@Test
	public void testTwoValidSignaturesOfSameDomainAreReportedOnce() throws Exception {
		final List<String> headerLines = DkimTestSigner.standardHeaderLines(FROM_ADDRESS);
		final String firstSignature = signer.createSignatureHeaderLine(headerLines, BODY, tags("relaxed/relaxed"));
		final String secondSignature = signer.createSignatureHeaderLine(headerLines, BODY, tags("simple/simple"));
		headerLines.add(0, secondSignature);
		final DkimVerificationResult result = DkimUtilities.verifyDkimSignatures(DkimTestSigner.toMessage(firstSignature, headerLines, BODY), DkimUtilities.DomainAlignment.FROM);
		assertEquals(2, result.getSignatureResults().size());
		assertTrue(result.getSignatureResults().get(0).isAligned());
		assertTrue(result.getSignatureResults().get(1).isAligned());
		assertEquals(List.of(DOMAIN), result.getValidDomains());
		assertEquals("", result.getErrorMessage());
	}

	// ---- Generic (non MIME) messages ----

	@Test
	public void testNonMimeMessage() throws Exception {
		final MimeMessage mimeMessage = signer.createSignedMessage(DkimTestSigner.standardHeaderLines(FROM_ADDRESS), BODY, tags("relaxed/relaxed"));
		final NonMimeMessage message = new NonMimeMessage(mimeMessage);
		assertEquals(Boolean.TRUE, DkimUtilities.verifyDkimSignature(message));

		final MimeMessage tamperedMimeMessage = signer.createSignedMessage(DkimTestSigner.standardHeaderLines(FROM_ADDRESS), BODY, tags("relaxed/relaxed"));
		tamperedMimeMessage.setHeader("Subject", "Changed subject");
		assertEquals(Boolean.FALSE, DkimUtilities.checkDkimSignature(new NonMimeMessage(tamperedMimeMessage)));
	}

	@Test
	public void testNonMimeMessageWithoutSignature() throws Exception {
		final NonMimeMessage message = new NonMimeMessage(DkimTestSigner.toMessage(null, DkimTestSigner.standardHeaderLines(FROM_ADDRESS), BODY));
		assertNull(DkimUtilities.checkDkimSignature(message));
	}
}

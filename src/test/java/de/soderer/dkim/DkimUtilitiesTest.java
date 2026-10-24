package de.soderer.dkim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Tests of the helper methods of {@link DkimUtilities}: canonicalization, DKIM-Quoted-Printable, tag parsing, header handling and the DomainKey cache.
 */
@SuppressWarnings("static-method")
public class DkimUtilitiesTest {
	private static final long TWO_HOURS_MILLIS = 2 * 60 * 60 * 1000L;

	private static DomainKey createDomainKey() throws Exception {
		final KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
		keyPairGenerator.initialize(1024);
		final Map<Character, String> tags = new HashMap<>();
		tags.put('p', Base64.getEncoder().encodeToString(keyPairGenerator.generateKeyPair().getPublic().getEncoded()));
		return new DomainKey(tags);
	}

	@SuppressWarnings("unchecked")
	private static Map<String, DomainKey> getCacheMap() throws Exception {
		final Field cacheField = DkimUtilities.class.getDeclaredField("DOMAINKEY_CACHE");
		cacheField.setAccessible(true);
		return (Map<String, DomainKey>) cacheField.get(null);
	}

	private static Object invokePrivateStatic(final String methodName, final Class<?> parameterType, final Object argument) throws Throwable {
		final Method method = DkimUtilities.class.getDeclaredMethod(methodName, parameterType);
		method.setAccessible(true);
		try {
			return method.invoke(null, argument);
		} catch (final InvocationTargetException e) {
			throw e.getCause();
		}
	}

	@Test
	public void testUtilityClassCannotBeInstantiated() throws Exception {
		final Constructor<DkimUtilities> constructor = DkimUtilities.class.getDeclaredConstructor();
		constructor.setAccessible(true);
		final InvocationTargetException exception = assertThrows(InvocationTargetException.class, constructor::newInstance);
		assertTrue(exception.getCause() instanceof IllegalStateException, String.valueOf(exception.getCause()));
	}

	@Test
	public void testDomainAlignmentHeaderNames() {
		assertEquals("Return-Path", DkimUtilities.DomainAlignment.RETURN_PATH.getHeaderName());
		assertEquals("From", DkimUtilities.DomainAlignment.FROM.getHeaderName());
		assertNull(DkimUtilities.DomainAlignment.NONE.getHeaderName());
		assertSame(DkimUtilities.DomainAlignment.FROM, DkimUtilities.DEFAULT_DOMAIN_ALIGNMENT);
	}

	// ---- Body canonicalization ----

	@Test
	public void testRelaxedBodyCanonicalization() {
		assertEquals("", DkimUtilities.canonicalizeBody(true, null));
		assertEquals("", DkimUtilities.canonicalizeBody(true, ""));
		assertEquals("", DkimUtilities.canonicalizeBody(true, "\r\n"));
		// Whitespace only lines at the end are removed completely
		assertEquals("", DkimUtilities.canonicalizeBody(true, " \t\r\n\r\n  \r\n"));
		assertEquals("abc\r\n", DkimUtilities.canonicalizeBody(true, "abc"));
		assertEquals("a b c\r\n", DkimUtilities.canonicalizeBody(true, "a  \t b\tc \t \r\n\r\n\r\n"));
		// Leading whitespace is compressed, but not removed
		assertEquals(" x\r\n", DkimUtilities.canonicalizeBody(true, "\t\t x"));
		// Empty lines in the middle are kept
		assertEquals("a\r\n\r\nb\r\n", DkimUtilities.canonicalizeBody(true, "a\r\n\r\nb\r\n"));
	}

	@Test
	public void testSimpleBodyCanonicalization() {
		assertEquals("\r\n", DkimUtilities.canonicalizeBody(false, null));
		assertEquals("\r\n", DkimUtilities.canonicalizeBody(false, ""));
		assertEquals("\r\n", DkimUtilities.canonicalizeBody(false, "\r\n\r\n\r\n"));
		assertEquals("abc\r\n", DkimUtilities.canonicalizeBody(false, "abc"));
		assertEquals("abc\r\n", DkimUtilities.canonicalizeBody(false, "abc\r\n\r\n\r\n"));
		// Whitespace is kept unchanged
		assertEquals("  a  \t b  \r\n", DkimUtilities.canonicalizeBody(false, "  a  \t b  \r\n"));
	}

	@Test
	public void testBodyLineBreaksAreNormalized() {
		assertEquals("line1\r\nline2\r\nline3\r\n", DkimUtilities.canonicalizeBody(false, "line1\nline2\rline3\r\n"));
		assertEquals("line1\r\nline2\r\n", DkimUtilities.canonicalizeBody(true, "line1 \nline2\r\r\r"));
	}

	// ---- Header canonicalization ----

	@Test
	public void testHeaderCanonicalization() {
		assertEquals("Subject:  Some   Value ", DkimUtilities.canonicalizeHeader(false, "Subject", " Some   Value "));
		assertEquals("subject:Some Value", DkimUtilities.canonicalizeHeader(true, " Subject ", " Some \r\n\t  Value \r\n"));
	}

	@Test
	public void testHeaderLineCanonicalization() {
		final String foldedHeaderLine = "Subject :  A folded\r\n\t   header  value ";
		assertEquals(foldedHeaderLine, DkimUtilities.canonicalizeHeaderLine(false, foldedHeaderLine));
		assertEquals("subject:A folded header value", DkimUtilities.canonicalizeHeaderLine(true, foldedHeaderLine));
		// Only the first colon separates name and value
		assertEquals("x-time:12:30:00", DkimUtilities.canonicalizeHeaderLine(true, "X-Time: 12:30:00"));
	}

	// ---- Header names and lines ----

	@Test
	public void testSerializeHeaderNamesWithoutLineBreak() {
		assertEquals("", DkimUtilities.serializeHeaderNames(Collections.emptyList(), 3, 67));
		assertEquals("From", DkimUtilities.serializeHeaderNames(List.of("From"), 3, 67));
		assertEquals("From:To:Subject", DkimUtilities.serializeHeaderNames(List.of("From", "To", "Subject"), 3, 67));
	}

	@Test
	public void testSerializeHeaderNamesWithLineBreaks() {
		final List<String> headerNames = List.of("From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type", "Content-Transfer-Encoding");
		final int maximumLength = 20;
		final String serialized = DkimUtilities.serializeHeaderNames(headerNames, 3, maximumLength);

		assertTrue(serialized.contains("\r\n\t "));
		// Removing the folding results in the plain list
		assertEquals(String.join(":", headerNames), serialized.replace("\r\n\t ", ""));

		final String[] lines = serialized.split("\r\n");
		assertTrue(3 + lines[0].length() <= maximumLength, lines[0]);
		for (int i = 1; i < lines.length; i++) {
			// Names longer than the limit are kept on their own line
			assertTrue(lines[i].length() <= maximumLength || !lines[i].trim().contains(":"), lines[i]);
		}
	}

	@Test
	public void testGetHeaderName() {
		assertEquals("Subject", DkimUtilities.getHeaderName("Subject: value"));
		assertEquals("Subject", DkimUtilities.getHeaderName("  Subject  : value: with colon"));
		assertEquals("NoColon", DkimUtilities.getHeaderName(" NoColon "));
	}

	@Test
	public void testGetHeaderLinesByName() {
		final Map<String, LinkedList<String>> headerLinesByName = DkimUtilities.getHeaderLinesByName(Arrays.asList("From: a@example.com", "X-Dup: 1", "x-dup: 2", "X-DUP: 3"));
		assertEquals(2, headerLinesByName.size());
		assertEquals(List.of("From: a@example.com"), headerLinesByName.get("from"));
		assertEquals(List.of("X-Dup: 1", "x-dup: 2", "X-DUP: 3"), headerLinesByName.get("x-dup"));
	}

	@Test
	public void testRemoveSignatureValue() {
		assertEquals("DKIM-Signature: b=; bh=xyz=; d=example.com", DkimUtilities.removeSignatureValue("DKIM-Signature: b=abc; bh=xyz=; d=example.com"));
		// Whitespace around the tag name is kept, the folded value is removed
		assertEquals("DKIM-Signature: v=1;\r\n\tb =", DkimUtilities.removeSignatureValue("DKIM-Signature: v=1;\r\n\tb = abc\r\n def"));
		// Only the first "b=" tag is emptied
		assertEquals("DKIM-Signature: b=; x=1; b=second", DkimUtilities.removeSignatureValue("DKIM-Signature: b=first; x=1; b=second"));
		// Without "b=" tag the header is unchanged
		assertEquals("DKIM-Signature: v=1; bh=abc", DkimUtilities.removeSignatureValue("DKIM-Signature: v=1; bh=abc"));
	}

	// ---- DKIM-Quoted-Printable ----

	@Test
	public void testEncodeDkimQuotedPrintable() {
		assertEquals("", DkimUtilities.encodeDkimQuotedPrintable(""));
		assertEquals("user@example.com", DkimUtilities.encodeDkimQuotedPrintable("user@example.com"));
		assertEquals("a=20b=09c", DkimUtilities.encodeDkimQuotedPrintable("a b\tc"));
		assertEquals("!~", DkimUtilities.encodeDkimQuotedPrintable("!~"));
		assertEquals("=7F=0D=0A", DkimUtilities.encodeDkimQuotedPrintable("\u007f\r\n"));
		assertEquals("=E2=82=AC", DkimUtilities.encodeDkimQuotedPrintable("\u20ac"));
	}

	@Test
	public void testDecodeDkimQuotedPrintable() throws Exception {
		assertEquals("", DkimUtilities.decodeDkimQuotedPrintable(""));
		assertEquals("a b", DkimUtilities.decodeDkimQuotedPrintable("a=20b"));
		// Whitespace (including folding) is ignored, lowercase hex digits are allowed
		assertEquals("a=b\u00e4", DkimUtilities.decodeDkimQuotedPrintable(" a =3D\r\n\tb=c3=a4 "));
	}

	@Test
	public void testDkimQuotedPrintableRoundTrip() throws Exception {
		for (final String value : new String[] { "simple", "with space;and=equals", "\u00e4\u00f6\u00fc\u00df@m\u00fcnchen.de", "\u20ac\u0000\u007f" }) {
			assertEquals(value, DkimUtilities.decodeDkimQuotedPrintable(DkimUtilities.encodeDkimQuotedPrintable(value)));
		}
	}

	@Test
	public void testDecodeInvalidDkimQuotedPrintable() {
		for (final String invalidValue : new String[] { "abc=", "abc=4", "=G1", "=1G", "x=-1" }) {
			final Exception exception = assertThrows(Exception.class, () -> DkimUtilities.decodeDkimQuotedPrintable(invalidValue), invalidValue);
			assertTrue(exception.getMessage().contains("Invalid DKIM-Quoted-Printable value"));
		}
	}

	// ---- DomainKey record parsing ----

	@Test
	public void testParseDomainKeyTags() throws Exception {
		assertTrue(DkimUtilities.parseDomainKeyTags("").isEmpty());
		assertTrue(DkimUtilities.parseDomainKeyTags(" ; ; ").isEmpty());

		final Map<Character, String> tags = DkimUtilities.parseDomainKeyTags(" v = DKIM1 ;k=rsa;p=ab=cd=;t=y:s");
		assertEquals("DKIM1", tags.get('v'));
		assertEquals("rsa", tags.get('k'));
		// Only the first "=" separates name and value
		assertEquals("ab=cd=", tags.get('p'));
		assertEquals("y:s", tags.get('t'));
		// Empty values are kept (e.g. revoked key "p=")
		assertEquals("", DkimUtilities.parseDomainKeyTags("v=DKIM1; p=").get('p'));
	}

	@Test
	public void testParseInvalidDomainKeyTags() {
		final Exception withoutEquals = assertThrows(Exception.class, () -> DkimUtilities.parseDomainKeyTags("v=DKIM1; broken; p=abc"));
		assertTrue(withoutEquals.getMessage().contains("Invalid tag 'broken'"));

		assertThrows(Exception.class, () -> DkimUtilities.parseDomainKeyTags("v=DKIM1;  =value"));
	}

	// ---- DNS helpers (private, tested via reflection without network access) ----

	@Test
	public void testUnquoteRecordValue() throws Throwable {
		assertEquals("v=DKIM1; k=rsa; p=ABC", invokePrivateStatic("unquoteRecordValue", String.class, "\"v=DKIM1; k=rsa; \" \"p=ABC\""));
		assertEquals("v=DKIM1; p=ABC", invokePrivateStatic("unquoteRecordValue", String.class, "'v=DKIM1; ' 'p=ABC'"));
		// Unquoted strings are joined without the separating spaces
		assertEquals("v=DKIM1;p=ABC", invokePrivateStatic("unquoteRecordValue", String.class, "v=DKIM1; p=ABC"));

		final Exception exception = assertThrows(Exception.class, () -> invokePrivateStatic("unquoteRecordValue", String.class, ""));
		assertTrue(exception.getMessage().contains("Unable to parse DKIM record"));
	}

	@Test
	public void testDnsEnvironmentHasTimeouts() throws Exception {
		final Method method = DkimUtilities.class.getDeclaredMethod("getEnvironment");
		method.setAccessible(true);
		@SuppressWarnings("unchecked")
		final Hashtable<String, String> environment = (Hashtable<String, String>) method.invoke(null);
		assertEquals("com.sun.jndi.dns.DnsContextFactory", environment.get("java.naming.factory.initial"));
		// Protection against unresponsive DNS servers
		assertNotNull(environment.get("com.sun.jndi.dns.timeout.initial"));
		assertNotNull(environment.get("com.sun.jndi.dns.timeout.retries"));
	}

	// ---- DomainKey cache ----

	@Test
	public void testCacheTtl() {
		final long originalCacheTtl = DkimUtilities.getCacheTtl();
		try {
			DkimUtilities.setCacheTtl(12345);
			assertEquals(12345, DkimUtilities.getCacheTtl());
			DkimUtilities.setCacheTtl(0);
			assertEquals(0, DkimUtilities.getCacheTtl());
			// Negative values restore the default
			DkimUtilities.setCacheTtl(-1);
			assertEquals(TWO_HOURS_MILLIS, DkimUtilities.getCacheTtl());
		} finally {
			DkimUtilities.setCacheTtl(originalCacheTtl);
		}
	}

	@Test
	public void testCachedDomainKeyIsReturned() throws Exception {
		final DomainKey domainKey = createDomainKey();
		DkimUtilities.cacheDomainKey("cache.example.org", "sel1", domainKey);
		assertSame(domainKey, DkimUtilities.getDomainKey("cache.example.org", "sel1"));
		assertTrue(getCacheMap().containsKey("sel1._domainkey.cache.example.org"));
	}

	@Test
	public void testCacheIsLimitedAndCanBeCleared() throws Exception {
		final Map<String, DomainKey> cache = getCacheMap();
		// Keep the keys cached by other tests
		final Map<String, DomainKey> originalEntries;
		synchronized (DkimUtilities.class) {
			originalEntries = new LinkedHashMap<>(cache);
		}
		try {
			final DomainKey domainKey = createDomainKey();
			DkimUtilities.cacheDomainKey("first.example.org", "sel", domainKey);
			for (int i = 0; i < 1000; i++) {
				DkimUtilities.cacheDomainKey("domain" + i + ".example.org", "sel", domainKey);
			}
			// The least recently used entry was removed
			assertEquals(1000, cache.size());
			assertTrue(!cache.containsKey("sel._domainkey.first.example.org"));
			assertTrue(cache.containsKey("sel._domainkey.domain999.example.org"));

			DkimUtilities.clearDomainKeyCache();
			assertTrue(cache.isEmpty());
		} finally {
			synchronized (DkimUtilities.class) {
				cache.clear();
				cache.putAll(originalEntries);
			}
		}
	}

	/**
	 * Real DNS lookup of a published DKIM key. Needs network access, so it only runs with "-Ddkim.dnsTests=true".
	 */
	@Test
	@EnabledIfSystemProperty(named = "dkim.dnsTests", matches = "true")
	public void testDnsLookup() throws Exception {
		final long originalCacheTtl = DkimUtilities.getCacheTtl();
		try {
			// TTL 0 forces a DNS lookup
			DkimUtilities.setCacheTtl(0);
			final DomainKey domainKey = DkimUtilities.getDomainKey("gmail.com", "20230601");
			assertNotNull(domainKey.getPublicKey());

			final Exception exception = assertThrows(Exception.class, () -> DkimUtilities.getDomainKey("example.invalid", "no-such-selector"));
			assertTrue(exception.getMessage().contains("Selector lookup failed") || exception.getMessage().contains("no TXT record"), exception.getMessage());
		} finally {
			DkimUtilities.setCacheTtl(originalCacheTtl);
		}
	}
}

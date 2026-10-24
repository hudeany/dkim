package de.soderer.dkim.utilities;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.util.Random;

import org.junit.jupiter.api.Test;

/**
 * Tests of the helper classes {@link Utilities}, {@link MailUtilities} and {@link IoUtilities}.
 */
@SuppressWarnings("static-method")
public class UtilitiesTest {
	private static void assertConstructorThrows(final Class<?> utilityClass) throws Exception {
		final Constructor<?> constructor = utilityClass.getDeclaredConstructor();
		constructor.setAccessible(true);
		final InvocationTargetException exception = assertThrows(InvocationTargetException.class, constructor::newInstance);
		assertTrue(exception.getCause() instanceof IllegalStateException, String.valueOf(exception.getCause()));
	}

	@Test
	public void testUtilityClassesCannotBeInstantiated() throws Exception {
		assertConstructorThrows(Utilities.class);
		assertConstructorThrows(MailUtilities.class);

		// IoUtilities has a private constructor without exception
		final Constructor<IoUtilities> constructor = IoUtilities.class.getDeclaredConstructor();
		constructor.setAccessible(true);
		constructor.newInstance();
	}

	// ---- Utilities ----

	@Test
	public void testIsBlank() {
		assertTrue(Utilities.isBlank(null));
		assertTrue(Utilities.isBlank(""));
		assertTrue(Utilities.isBlank(" \t\r\n"));
		assertFalse(Utilities.isBlank(" x "));

		assertFalse(Utilities.isNotBlank(null));
		assertFalse(Utilities.isNotBlank("  "));
		assertTrue(Utilities.isNotBlank("x"));
	}

	// ---- MailUtilities ----

	@Test
	public void testGetDomainFromValidEmail() throws Exception {
		assertEquals("example.com", MailUtilities.getDomainFromEmail("user@example.com"));
		assertEquals("mail.example.co.uk", MailUtilities.getDomainFromEmail("first.last+tag@mail.example.co.uk"));
		assertEquals("example.com", MailUtilities.getDomainFromEmail("  user@example.com  "));
		assertEquals("example.com", MailUtilities.getDomainFromEmail("\"john doe\"@example.com"));
		// The last "@" separates the domain
		assertEquals("example.com", MailUtilities.getDomainFromEmail("\"a@b\"@example.com"));
		// Internationalized domain names
		assertEquals("m\u00fcnchen.de", MailUtilities.getDomainFromEmail("user@m\u00fcnchen.de"));
		assertEquals("xn--mnchen-3ya.de", MailUtilities.getDomainFromEmail("user@xn--mnchen-3ya.de"));
	}

	@Test
	public void testGetDomainFromInvalidEmail() {
		for (final String invalidEmail : new String[] { "", "no-at-sign", "@example.com", "user@", "us er@example.com", ".user@example.com", "user.@example.com", "user@localhost", "user@example", "user@-example.com", "user@example.c", "user@host.local" }) {
			final Exception exception = assertThrows(Exception.class, () -> MailUtilities.getDomainFromEmail(invalidEmail), invalidEmail);
			assertEquals("Invalid email address", exception.getMessage());
		}
	}

	@Test
	public void testIsValidUser() {
		assertTrue(MailUtilities.isValidUser("user"));
		assertTrue(MailUtilities.isValidUser("first.last"));
		assertTrue(MailUtilities.isValidUser("o'brien"));
		assertTrue(MailUtilities.isValidUser("\"quoted user\""));
		assertFalse(MailUtilities.isValidUser("first..last"));
		assertFalse(MailUtilities.isValidUser("user<x>"));
		assertFalse(MailUtilities.isValidUser("user,name"));
	}

	@Test
	public void testIsValidDomain() {
		assertTrue(MailUtilities.isValidDomain("example.com"));
		assertTrue(MailUtilities.isValidDomain("sub-domain.example.org"));
		assertTrue(MailUtilities.isValidDomain("example.xn--p1ai"));
		assertFalse(MailUtilities.isValidDomain("example"));
		assertFalse(MailUtilities.isValidDomain("example.com-"));
		assertFalse(MailUtilities.isValidDomain("exa_mple.com"));
		assertFalse(MailUtilities.isValidDomain("printer.LOCAL"));
		assertFalse(MailUtilities.isValidDomain("example.123"));
		// Labels longer than 63 characters are rejected by the IDN conversion
		assertFalse(MailUtilities.isValidDomain("a".repeat(64) + ".com"));
	}

	// ---- IoUtilities ----

	@Test
	public void testToByteArray() throws Exception {
		assertNull(IoUtilities.toByteArray(null));
		assertArrayEquals(new byte[0], IoUtilities.toByteArray(new ByteArrayInputStream(new byte[0])));

		// More data than the internal buffer size
		final byte[] data = new byte[10000];
		new Random(42).nextBytes(data);
		assertArrayEquals(data, IoUtilities.toByteArray(new ByteArrayInputStream(data)));
	}

	@Test
	public void testCopy() throws Exception {
		final byte[] data = new byte[5000];
		new Random(7).nextBytes(data);
		final ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
		assertEquals(data.length, IoUtilities.copy(new ByteArrayInputStream(data), outputStream));
		assertArrayEquals(data, outputStream.toByteArray());

		assertEquals(0, IoUtilities.copy(new ByteArrayInputStream(new byte[0]), new ByteArrayOutputStream()));
	}
}

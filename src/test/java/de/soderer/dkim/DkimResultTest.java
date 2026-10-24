package de.soderer.dkim;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * Tests of the result classes {@link DkimVerificationResult} and {@link DkimSignatureResult}.
 */
@SuppressWarnings("static-method")
public class DkimResultTest {
	private static final DkimSignatureResult VALID = new DkimSignatureResult("example.com", "sel", true, true, null);
	private static final DkimSignatureResult VALID_SECOND_SELECTOR = new DkimSignatureResult("example.com", "sel2", true, true, null);
	private static final DkimSignatureResult VALID_OTHER_DOMAIN = new DkimSignatureResult("other.example.net", "sel", true, true, null);
	private static final DkimSignatureResult NOT_ALIGNED = new DkimSignatureResult("mailer.example.net", "sel", true, false, "domain mismatch");
	private static final DkimSignatureResult INVALID = new DkimSignatureResult(null, null, false, false, "broken signature");

	@Test
	public void testSignatureResultGetters() {
		assertEquals("example.com", VALID.getDomain());
		assertEquals("sel", VALID.getSelector());
		assertTrue(VALID.isValid());
		assertTrue(VALID.isAligned());
		assertNull(VALID.getErrorMessage());

		assertTrue(NOT_ALIGNED.isValid());
		assertFalse(NOT_ALIGNED.isAligned());
		assertEquals("domain mismatch", NOT_ALIGNED.getErrorMessage());
	}

	@Test
	public void testSignatureResultToString() {
		assertEquals("DKIM signature d=example.com s=sel: valid", VALID.toString());
		assertEquals("DKIM signature d=mailer.example.net s=sel: valid, but domain does not match: domain mismatch", NOT_ALIGNED.toString());
		assertEquals("DKIM signature d=null s=null: invalid: broken signature", INVALID.toString());
	}

	@Test
	public void testUnsignedResult() {
		final DkimVerificationResult result = new DkimVerificationResult(Collections.emptyList());
		assertFalse(result.isSigned());
		assertFalse(result.isValid());
		assertTrue(result.getValidDomains().isEmpty());
		assertEquals("Message has no DKIM signature", result.getErrorMessage());
		assertEquals("Unsigned []", result.toString());
	}

	@Test
	public void testInvalidResult() {
		final DkimVerificationResult result = new DkimVerificationResult(Arrays.asList(INVALID, NOT_ALIGNED));
		assertTrue(result.isSigned());
		assertFalse(result.isValid());
		assertTrue(result.getValidDomains().isEmpty());
		assertEquals(INVALID + "\n" + NOT_ALIGNED, result.getErrorMessage());
		assertTrue(result.toString().startsWith("Invalid ["));
	}

	@Test
	public void testValidResult() {
		final DkimVerificationResult result = new DkimVerificationResult(Arrays.asList(INVALID, VALID, VALID_OTHER_DOMAIN, VALID_SECOND_SELECTOR));
		assertTrue(result.isSigned());
		assertTrue(result.isValid());
		// Each domain is listed once, in order of appearance
		assertEquals(Arrays.asList("example.com", "other.example.net"), result.getValidDomains());
		// Only the failed signatures are reported
		assertEquals(INVALID.toString(), result.getErrorMessage());
		assertTrue(result.toString().startsWith("Valid ["));
	}

	@Test
	public void testSignatureResultsAreCopiedAndUnmodifiable() {
		final List<DkimSignatureResult> signatureResults = new ArrayList<>(Arrays.asList(VALID));
		final DkimVerificationResult result = new DkimVerificationResult(signatureResults);
		signatureResults.add(INVALID);
		assertEquals(1, result.getSignatureResults().size());
		assertThrows(UnsupportedOperationException.class, () -> result.getSignatureResults().add(INVALID));
	}
}

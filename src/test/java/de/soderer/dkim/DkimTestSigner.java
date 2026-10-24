package de.soderer.dkim;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Map.Entry;

import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;

/**
 * Test helper, which creates DKIM-Signature headers with arbitrary tags.
 * <p>
 * Unlike {@link DkimSignedMessage}, this signer allows creating signatures with any combination of tags (e.g. x=, l=, i=, missing or invalid tags),
 * so that every verification path of {@link DkimUtilities} can be reached with a cryptographically correct (or deliberately broken) signature.
 * <p>
 * Tag handling:
 * <ul>
 * <li>The tags are written in the given order, followed by "b=".</li>
 * <li>If no "bh" tag is given, the body hash is computed (respecting c= and l=).</li>
 * <li>The canonicalization is taken from the "c" tag (default "simple/simple", single value means "header/simple") as defined in RFC 6376.</li>
 * </ul>
 */
final class DkimTestSigner {
	/**
	 * Session used for parsing the created messages.
	 */
	static final Session SESSION = Session.getInstance(new java.util.Properties());

	/**
	 * Private key used for signing.
	 */
	private final RSAPrivateKey privateKey;

	/**
	 * Creates a signer.
	 *
	 * @param privateKey the private key used for signing
	 */
	DkimTestSigner(final RSAPrivateKey privateKey) {
		this.privateKey = privateKey;
	}

	/**
	 * Creates a modifiable tag map with the mandatory tags of a valid signature.
	 *
	 * @param domain signing domain (d=)
	 * @param selector key selector (s=)
	 * @param canonicalization canonicalization (c=) or null to omit the tag
	 * @param signedHeaderNames signed header names (h=)
	 * @return the tags in output order
	 */
	static LinkedHashMap<String, String> defaultTags(final String domain, final String selector, final String canonicalization, final String signedHeaderNames) {
		final LinkedHashMap<String, String> tags = new LinkedHashMap<>();
		tags.put("v", "1");
		tags.put("a", "rsa-sha256");
		if (canonicalization != null) {
			tags.put("c", canonicalization);
		}
		tags.put("d", domain);
		tags.put("s", selector);
		tags.put("h", signedHeaderNames);
		return tags;
	}

	/**
	 * Creates the complete signed DKIM-Signature header line (without trailing CRLF).
	 *
	 * @param headerLines the header lines of the message (without DKIM-Signature)
	 * @param body the message body
	 * @param tags the signature tags (without "b")
	 * @return the DKIM-Signature header line
	 * @throws Exception if signing fails
	 */
	String createSignatureHeaderLine(final List<String> headerLines, final String body, final Map<String, String> tags) throws Exception {
		final Map<String, String> signatureTags = new LinkedHashMap<>(tags);

		boolean relaxedHeader = false;
		boolean relaxedBody = false;
		final String canonicalization = signatureTags.get("c");
		if (canonicalization != null) {
			final String[] parts = canonicalization.toLowerCase(Locale.ROOT).split("/");
			relaxedHeader = "relaxed".equals(parts[0]);
			relaxedBody = parts.length > 1 && "relaxed".equals(parts[1]);
		}

		if (!signatureTags.containsKey("bh")) {
			String canonicalBody = DkimUtilities.canonicalizeBody(relaxedBody, body);
			final String bodyLength = signatureTags.get("l");
			if (bodyLength != null && bodyLength.matches("-?\\d+")) {
				// Invalid values are written unchanged, so that verifiers can be tested with them
				final long length = Long.parseLong(bodyLength);
				if (length >= 0 && length <= canonicalBody.length()) {
					canonicalBody = canonicalBody.substring(0, (int) length);
				}
			}
			final byte[] bodyHash = MessageDigest.getInstance("SHA-256").digest(canonicalBody.getBytes(StandardCharsets.ISO_8859_1));
			signatureTags.put("bh", Base64.getEncoder().encodeToString(bodyHash));
		}

		final StringBuilder headerValue = new StringBuilder();
		for (final Entry<String, String> entry : signatureTags.entrySet()) {
			headerValue.append(entry.getKey()).append('=').append(entry.getValue()).append("; ");
		}
		headerValue.append("b=");
		final String unsignedHeaderLine = "DKIM-Signature: " + headerValue;

		// Collect the signed header lines bottom up for multiple occurrences, as verifiers do
		final Map<String, LinkedList<String>> headerLinesByName = DkimUtilities.getHeaderLinesByName(headerLines);
		final StringBuilder signedData = new StringBuilder();
		final String signedHeaderNames = signatureTags.get("h");
		if (signedHeaderNames != null) {
			for (final String headerName : signedHeaderNames.split(":")) {
				final LinkedList<String> availableHeaderLines = headerLinesByName.get(headerName.trim().toLowerCase(Locale.ROOT));
				if (availableHeaderLines != null && !availableHeaderLines.isEmpty()) {
					signedData.append(DkimUtilities.canonicalizeHeaderLine(relaxedHeader, availableHeaderLines.removeLast())).append("\r\n");
				}
			}
		}
		signedData.append(DkimUtilities.canonicalizeHeaderLine(relaxedHeader, unsignedHeaderLine));

		final Signature signature = Signature.getInstance(DkimUtilities.SIGNATURE_ALGORITHM_NAME);
		signature.initSign(privateKey);
		signature.update(signedData.toString().getBytes(StandardCharsets.UTF_8));
		return unsignedHeaderLine + Base64.getEncoder().encodeToString(signature.sign());
	}

	/**
	 * Creates a signed message as it would be received.
	 *
	 * @param headerLines the header lines of the message (without DKIM-Signature)
	 * @param body the message body
	 * @param tags the signature tags (without "b")
	 * @return the parsed message
	 * @throws Exception if signing or parsing fails
	 */
	MimeMessage createSignedMessage(final List<String> headerLines, final String body, final Map<String, String> tags) throws Exception {
		return toMessage(createSignatureHeaderLine(headerLines, body, tags), headerLines, body);
	}

	/**
	 * Assembles and parses a message.
	 *
	 * @param dkimSignatureHeaderLine the DKIM-Signature header line or null
	 * @param headerLines the other header lines
	 * @param body the message body
	 * @return the parsed message
	 * @throws Exception if parsing fails
	 */
	static MimeMessage toMessage(final String dkimSignatureHeaderLine, final List<String> headerLines, final String body) throws Exception {
		final List<String> allHeaderLines = new ArrayList<>();
		if (dkimSignatureHeaderLine != null) {
			allHeaderLines.add(dkimSignatureHeaderLine);
		}
		allHeaderLines.addAll(headerLines);
		final String messageText = String.join("\r\n", allHeaderLines) + "\r\n\r\n" + body;
		return new MimeMessage(SESSION, new ByteArrayInputStream(messageText.getBytes(StandardCharsets.ISO_8859_1)));
	}

	/**
	 * Returns standard header lines of a test message.
	 *
	 * @param fromAddress the address of the From header or null to omit the header
	 * @return modifiable list of header lines
	 */
	static List<String> standardHeaderLines(final String fromAddress) {
		final List<String> headerLines = new ArrayList<>();
		if (fromAddress != null) {
			headerLines.add("From: Sender <" + fromAddress + ">");
		}
		headerLines.add("To: recipient@example.com");
		headerLines.add("Subject: Test subject");
		headerLines.add("Date: Tue, 06 Oct 2026 12:00:00 +0000");
		headerLines.add("Message-ID: <test@example.com>");
		headerLines.add("MIME-Version: 1.0");
		headerLines.add("Content-Type: text/plain; charset=us-ascii");
		headerLines.add("Content-Transfer-Encoding: 7bit");
		return headerLines;
	}
}

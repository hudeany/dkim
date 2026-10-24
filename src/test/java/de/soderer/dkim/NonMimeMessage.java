package de.soderer.dkim;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Date;
import java.util.Enumeration;

import jakarta.activation.DataHandler;
import jakarta.mail.Address;
import jakarta.mail.Flags;
import jakarta.mail.Header;
import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import jakarta.mail.Multipart;
import jakarta.mail.internet.MimeMessage;

/**
 * Test helper: a {@link Message}, which is not a {@link MimeMessage}, delegating to a MimeMessage.
 * Used to test the code paths of {@link DkimUtilities} for generic messages (headers via getAllHeaders(), body via getInputStream()).
 */
final class NonMimeMessage extends Message {
	/**
	 * The message all calls are delegated to.
	 */
	private final MimeMessage delegate;

	/**
	 * Creates a wrapper.
	 *
	 * @param delegate the message all calls are delegated to
	 */
	NonMimeMessage(final MimeMessage delegate) {
		this.delegate = delegate;
	}

	@Override
	public Address[] getFrom() throws MessagingException {
		return delegate.getFrom();
	}

	@Override
	public void setFrom() throws MessagingException {
		delegate.setFrom();
	}

	@Override
	public void setFrom(final Address address) throws MessagingException {
		delegate.setFrom(address);
	}

	@Override
	public void addFrom(final Address[] addresses) throws MessagingException {
		delegate.addFrom(addresses);
	}

	@Override
	public Address[] getRecipients(final RecipientType type) throws MessagingException {
		return delegate.getRecipients(type);
	}

	@Override
	public void setRecipients(final RecipientType type, final Address[] addresses) throws MessagingException {
		delegate.setRecipients(type, addresses);
	}

	@Override
	public void addRecipients(final RecipientType type, final Address[] addresses) throws MessagingException {
		delegate.addRecipients(type, addresses);
	}

	@Override
	public String getSubject() throws MessagingException {
		return delegate.getSubject();
	}

	@Override
	public void setSubject(final String subject) throws MessagingException {
		delegate.setSubject(subject);
	}

	@Override
	public Date getSentDate() throws MessagingException {
		return delegate.getSentDate();
	}

	@Override
	public void setSentDate(final Date date) throws MessagingException {
		delegate.setSentDate(date);
	}

	@Override
	public Date getReceivedDate() throws MessagingException {
		return delegate.getReceivedDate();
	}

	@Override
	public Flags getFlags() throws MessagingException {
		return delegate.getFlags();
	}

	@Override
	public void setFlags(final Flags flag, final boolean set) throws MessagingException {
		delegate.setFlags(flag, set);
	}

	@Override
	public Message reply(final boolean replyToAll) throws MessagingException {
		return delegate.reply(replyToAll);
	}

	@Override
	public void saveChanges() throws MessagingException {
		delegate.saveChanges();
	}

	@Override
	public int getSize() throws MessagingException {
		return delegate.getSize();
	}

	@Override
	public int getLineCount() throws MessagingException {
		return delegate.getLineCount();
	}

	@Override
	public String getContentType() throws MessagingException {
		return delegate.getContentType();
	}

	@Override
	public boolean isMimeType(final String mimeType) throws MessagingException {
		return delegate.isMimeType(mimeType);
	}

	@Override
	public String getDisposition() throws MessagingException {
		return delegate.getDisposition();
	}

	@Override
	public void setDisposition(final String disposition) throws MessagingException {
		delegate.setDisposition(disposition);
	}

	@Override
	public String getDescription() throws MessagingException {
		return delegate.getDescription();
	}

	@Override
	public void setDescription(final String description) throws MessagingException {
		delegate.setDescription(description);
	}

	@Override
	public String getFileName() throws MessagingException {
		return delegate.getFileName();
	}

	@Override
	public void setFileName(final String filename) throws MessagingException {
		delegate.setFileName(filename);
	}

	@Override
	public InputStream getInputStream() throws IOException, MessagingException {
		return delegate.getInputStream();
	}

	@Override
	public DataHandler getDataHandler() throws MessagingException {
		return delegate.getDataHandler();
	}

	@Override
	public Object getContent() throws IOException, MessagingException {
		return delegate.getContent();
	}

	@Override
	public void setDataHandler(final DataHandler dataHandler) throws MessagingException {
		delegate.setDataHandler(dataHandler);
	}

	@Override
	public void setContent(final Object object, final String type) throws MessagingException {
		delegate.setContent(object, type);
	}

	@Override
	public void setText(final String text) throws MessagingException {
		delegate.setText(text);
	}

	@Override
	public void setContent(final Multipart multipart) throws MessagingException {
		delegate.setContent(multipart);
	}

	@Override
	public void writeTo(final OutputStream outputStream) throws IOException, MessagingException {
		delegate.writeTo(outputStream);
	}

	@Override
	public String[] getHeader(final String headerName) throws MessagingException {
		return delegate.getHeader(headerName);
	}

	@Override
	public void setHeader(final String headerName, final String value) throws MessagingException {
		delegate.setHeader(headerName, value);
	}

	@Override
	public void addHeader(final String headerName, final String value) throws MessagingException {
		delegate.addHeader(headerName, value);
	}

	@Override
	public void removeHeader(final String headerName) throws MessagingException {
		delegate.removeHeader(headerName);
	}

	@Override
	public Enumeration<Header> getAllHeaders() throws MessagingException {
		return delegate.getAllHeaders();
	}

	@Override
	public Enumeration<Header> getMatchingHeaders(final String[] headerNames) throws MessagingException {
		return delegate.getMatchingHeaders(headerNames);
	}

	@Override
	public Enumeration<Header> getNonMatchingHeaders(final String[] headerNames) throws MessagingException {
		return delegate.getNonMatchingHeaders(headerNames);
	}
}

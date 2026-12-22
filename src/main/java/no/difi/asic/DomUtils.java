package no.difi.asic;

import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerException;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static javax.xml.xpath.XPathConstants.NODESET;

public class DomUtils {

    private static final DocumentBuilderFactory documentBuilderFactory;
    private static final TransformerFactory transformerFactory;

    static {
        transformerFactory = TransformerFactory.newInstance();
        documentBuilderFactory = DocumentBuilderFactory.newInstance();
        documentBuilderFactory.setNamespaceAware(true);
    }

    private DomUtils() {
    }

    public static Document newEmptyXmlDocument() {
        try {
            return documentBuilderFactory.newDocumentBuilder().newDocument();
        } catch (ParserConfigurationException e) {
            throw new IllegalStateException("Unable to create new Document. ", e);
        }
    }

    /**
     * Parses XML written by this library, e.g. by a JAXB marshaller. Not for XML read from a container.
     */
    static Document parse(byte[] xml) {
        try {
            return documentBuilderFactory.newDocumentBuilder().parse(new ByteArrayInputStream(xml));
        } catch (ParserConfigurationException | SAXException | IOException e) {
            throw new IllegalStateException("Unable to parse XML", e);
        }
    }

    /**
     * Parses XML read from a container, e.g. before unmarshalling it with JAXB, so the parser is not the one chosen
     * by the JAXB implementation: documents with a DOCTYPE are rejected, so no entity is expanded or resolved (XXE).
     *
     * @param what name of the document, for the error message
     * @throws IllegalStateException if the XML is not well-formed or has a DOCTYPE
     */
    static Document parseUntrusted(InputStream xml, String what) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);

            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.setErrorHandler(null);
            return builder.parse(xml);
        } catch (ParserConfigurationException e) {
            throw new IllegalStateException("Unable to configure XML parser", e);
        } catch (SAXException | IOException e) {
            throw new IllegalStateException(String.format("Unable to read %s as XML: %s", what, e.getMessage()), e);
        }
    }

    public static Stream<Node> allNodesBelow(Node node) {
        try {
            NodeList nodeList = (NodeList) XPathFactory.newInstance().newXPath().evaluate(". | .//node() | .//@*", node, NODESET);
            return IntStream.range(0, nodeList.getLength()).mapToObj(nodeList::item);
        } catch (XPathExpressionException e) {
            throw new IllegalStateException("allNodesBelow failed!", e);
        }
    }

    public static byte[] serializeToXml(Node root) {
        try (ByteArrayOutputStream outputStream = new ByteArrayOutputStream()) {
            Transformer transformer = transformerFactory.newTransformer();
            transformer.transform(new DOMSource(root), new StreamResult(outputStream));
            return outputStream.toByteArray();
        } catch (TransformerException | IOException e) {
            throw new IllegalStateException("Unable to serialize XML", e);
        }
    }
}
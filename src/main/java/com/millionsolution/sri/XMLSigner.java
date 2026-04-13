package com.millionsolution.sri;

import org.apache.xml.security.Init;
import org.apache.xml.security.algorithms.MessageDigestAlgorithm;
import org.apache.xml.security.c14n.Canonicalizer;
import org.apache.xml.security.signature.ObjectContainer;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.transforms.Transforms;
import org.apache.xml.security.utils.Constants;
import org.apache.xml.security.utils.XMLUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.File;
import java.io.FileOutputStream;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.concurrent.ThreadLocalRandom;

public class XMLSigner {

    static {
        Init.init();
    }

    private static final String DS_NS = Constants.SignatureSpecNS;
    private static final String XADES_NS = "http://uri.etsi.org/01903/v1.3.2#";
    private static final String XADES_PREFIX = "etsi";

    public static void sign(String inputPath, String outputPath, PrivateKey privateKey, X509Certificate cert) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);

        Document doc = dbf.newDocumentBuilder().parse(new File(inputPath));
        Element root = doc.getDocumentElement();

        String rootId = ensureRootId(root);

        String signatureId = "Signature" + randomNumericId();
        String signedInfoId = "Signature-SignedInfo" + randomNumericId();
        String signatureValueId = "SignatureValue" + randomNumericId();
        String keyInfoId = "Certificate" + randomNumericId();
        String objectId = signatureId + "-Object" + randomNumericId();
        String signedPropertiesId = signatureId + "-SignedProperties" + randomNumericId();
        String referenceDocId = "Reference-ID-" + randomNumericId();
        String referenceKeyInfoId = null;
        String referenceSignedPropsId = "SignedPropertiesID" + randomNumericId();

        XMLSignature signature = new XMLSignature(
                doc,
                "",
                XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA1,
                Canonicalizer.ALGO_ID_C14N_OMIT_COMMENTS
        );

        Element sigEl = signature.getElement();
        sigEl.setAttribute("Id", signatureId);
        sigEl.setIdAttribute("Id", true);
        sigEl.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:etsi", XADES_NS);

        Element signedInfo = (Element) sigEl.getElementsByTagNameNS(DS_NS, "SignedInfo").item(0);
        if (signedInfo != null) {
            signedInfo.setAttribute("Id", signedInfoId);
            signedInfo.setIdAttribute("Id", true);
        }

        Element signatureValue = (Element) sigEl.getElementsByTagNameNS(DS_NS, "SignatureValue").item(0);
        if (signatureValue != null) {
            signatureValue.setAttribute("Id", signatureValueId);
            signatureValue.setIdAttribute("Id", true);
        }

        root.appendChild(sigEl);

        addKeyInfo(signature, cert, keyInfoId);

        ObjectContainer objectContainer = buildXadesObject(
                doc,
                signatureId,
                objectId,
                signedPropertiesId,
                referenceDocId,
                cert
        );
        signature.appendObject(objectContainer);

        signature.addDocument(
                "#" + signedPropertiesId,
                null,
                MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1,
                referenceSignedPropsId,
                "http://uri.etsi.org/01903#SignedProperties"
        );

        signature.addDocument(
                "#" + keyInfoId,
                null,
                MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1,
                referenceKeyInfoId,
                null
        );

        Transforms docTransforms = new Transforms(doc);
        docTransforms.addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE);

        signature.addDocument(
                "#" + rootId,
                docTransforms,
                MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1,
                referenceDocId,
                null
        );

        reorderReferences(signature);

        signature.sign(privateKey);

        try (FileOutputStream os = new FileOutputStream(outputPath)) {
            XMLUtils.outputDOM(doc, os, true);
        }
    }

    private static void addKeyInfo(XMLSignature signature, X509Certificate cert, String keyInfoId) throws Exception {
        signature.addKeyInfo(cert);
        signature.addKeyInfo(cert.getPublicKey());

        Element keyInfo = (Element) signature.getElement().getElementsByTagNameNS(DS_NS, "KeyInfo").item(0);
        if (keyInfo != null) {
            keyInfo.setAttribute("Id", keyInfoId);
            keyInfo.setIdAttribute("Id", true);
        }
    }

    private static ObjectContainer buildXadesObject(
            Document doc,
            String signatureId,
            String objectId,
            String signedPropertiesId,
            String referenceDocId,
            X509Certificate cert
    ) throws Exception {

        ObjectContainer objectContainer = new ObjectContainer(doc);
        objectContainer.setId(objectId);
        objectContainer.getElement().setIdAttribute("Id", true);

        Element qualifyingProperties = doc.createElementNS(XADES_NS, XADES_PREFIX + ":QualifyingProperties");
        qualifyingProperties.setAttribute("Target", "#" + signatureId);

        Element signedProperties = doc.createElementNS(XADES_NS, XADES_PREFIX + ":SignedProperties");
        signedProperties.setAttribute("Id", signedPropertiesId);
        signedProperties.setIdAttribute("Id", true);

        Element signedSignatureProperties = doc.createElementNS(XADES_NS, XADES_PREFIX + ":SignedSignatureProperties");

        Element signingTime = doc.createElementNS(XADES_NS, XADES_PREFIX + ":SigningTime");
        signingTime.setTextContent(
                OffsetDateTime.now(ZoneOffset.UTC)
                        .withNano(0)
                        .format(DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss+00:00"))
        );
        signedSignatureProperties.appendChild(signingTime);

        Element signingCertificate = doc.createElementNS(XADES_NS, XADES_PREFIX + ":SigningCertificate");
        Element certEl = doc.createElementNS(XADES_NS, XADES_PREFIX + ":Cert");

        Element certDigest = doc.createElementNS(XADES_NS, XADES_PREFIX + ":CertDigest");
        Element digestMethod = doc.createElementNS(DS_NS, "ds:DigestMethod");
        digestMethod.setAttribute("Algorithm", MessageDigestAlgorithm.ALGO_ID_DIGEST_SHA1);

        Element digestValue = doc.createElementNS(DS_NS, "ds:DigestValue");
        digestValue.setTextContent(base64Sha1(cert.getEncoded()));

        certDigest.appendChild(digestMethod);
        certDigest.appendChild(digestValue);

        Element issuerSerial = doc.createElementNS(XADES_NS, XADES_PREFIX + ":IssuerSerial");

        Element issuerName = doc.createElementNS(DS_NS, "ds:X509IssuerName");
        issuerName.setTextContent(cert.getIssuerX500Principal().getName());

        Element serialNumber = doc.createElementNS(DS_NS, "ds:X509SerialNumber");
        serialNumber.setTextContent(cert.getSerialNumber().toString());

        issuerSerial.appendChild(issuerName);
        issuerSerial.appendChild(serialNumber);

        certEl.appendChild(certDigest);
        certEl.appendChild(issuerSerial);
        signingCertificate.appendChild(certEl);
        signedSignatureProperties.appendChild(signingCertificate);

        Element signedDataObjectProperties = doc.createElementNS(XADES_NS, XADES_PREFIX + ":SignedDataObjectProperties");
        Element dataObjectFormat = doc.createElementNS(XADES_NS, XADES_PREFIX + ":DataObjectFormat");
        dataObjectFormat.setAttribute("ObjectReference", "#" + referenceDocId);

        Element description = doc.createElementNS(XADES_NS, XADES_PREFIX + ":Description");
        description.setTextContent("contenido comprobante");

        Element mimeType = doc.createElementNS(XADES_NS, XADES_PREFIX + ":MimeType");
        mimeType.setTextContent("text/xml");

        dataObjectFormat.appendChild(description);
        dataObjectFormat.appendChild(mimeType);
        signedDataObjectProperties.appendChild(dataObjectFormat);

        signedProperties.appendChild(signedSignatureProperties);
        signedProperties.appendChild(signedDataObjectProperties);
        qualifyingProperties.appendChild(signedProperties);
        objectContainer.appendChild(qualifyingProperties);

        return objectContainer;
    }

    private static void reorderReferences(XMLSignature signature) {
        Element signedInfo = (Element) signature.getElement().getElementsByTagNameNS(DS_NS, "SignedInfo").item(0);
        if (signedInfo == null) {
            return;
        }

        Element signedPropsRef = null;
        Element keyInfoRef = null;
        Element docRef = null;

        Node child = signedInfo.getFirstChild();
        while (child != null) {
            Node next = child.getNextSibling();

            if (child instanceof Element) {
                Element element = (Element) child;

                if (DS_NS.equals(element.getNamespaceURI()) && "Reference".equals(element.getLocalName())) {
                    String type = element.getAttribute("Type");
                    String uri = element.getAttribute("URI");

                    signedInfo.removeChild(element);

                    if ("http://uri.etsi.org/01903#SignedProperties".equals(type)) {
                        signedPropsRef = element;
                    } else if (uri != null && uri.startsWith("#Certificate")) {
                        keyInfoRef = element;
                    } else if (uri != null && uri.contains("comprobante")) {
                        docRef = element;
                    }
                }
            }

            child = next;
        }

        if (signedPropsRef != null) {
            signedInfo.appendChild(signedPropsRef);
        }
        if (keyInfoRef != null) {
            signedInfo.appendChild(keyInfoRef);
        }
        if (docRef != null) {
            signedInfo.appendChild(docRef);
        }
    }

    private static String ensureRootId(Element root) {
        String id = root.getAttribute("id");
        if (id == null || id.isBlank()) {
            id = root.getAttribute("Id");
        }

        if (id == null || id.isBlank()) {
            id = "comprobante";
            root.setAttribute("id", id);
        }

        if (root.hasAttribute("id")) {
            root.setIdAttribute("id", true);
        } else if (root.hasAttribute("Id")) {
            root.setIdAttribute("Id", true);
        }

        return id;
    }

    private static String base64Sha1(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return Base64.getEncoder().encodeToString(md.digest(data));
    }

    private static String randomNumericId() {
        return String.valueOf(ThreadLocalRandom.current().nextInt(100000, 9999999));
    }
}
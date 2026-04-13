package com.millionsolution.sri;

import java.io.File;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Enumeration;

public class Main {

    public static void main(String[] args) {
        try {
            if (args.length != 4 && args.length != 5) {
                System.out.println("Uso:");
                System.out.println("  java -jar sri.jar cert.p12 clave input.xml output.xml");
                System.out.println("  java -jar sri.jar cert.p12 clave input.xml rutaSalida nombreSalida.xml");
                return;
            }

            String p12Path = args[0];
            String password = args[1];
            String inputXml = args[2];

            String outputXml;
            if (args.length == 4) {
                outputXml = args[3];
            } else {
                outputXml = new File(args[3], args[4]).getAbsolutePath();
            }

            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (java.io.FileInputStream fis = new java.io.FileInputStream(p12Path)) {
                ks.load(fis, password.toCharArray());
            }

            String alias = null;
            Enumeration<String> aliases = ks.aliases();
            while (aliases.hasMoreElements()) {
                alias = aliases.nextElement();
            }

            if (alias == null) {
                throw new RuntimeException("No se encontró alias en el PKCS12");
            }

            PrivateKey privateKey = (PrivateKey) ks.getKey(alias, password.toCharArray());
            X509Certificate cert = (X509Certificate) ks.getCertificate(alias);

            System.out.println("PKCS12 cargado correctamente");
            System.out.println("Alias: " + alias);
            System.out.println("Titular: " + cert.getSubjectX500Principal().getName());

            XMLSigner.sign(inputXml, outputXml, privateKey, cert);

            System.out.println("Salida: " + outputXml);
            System.out.println("XML firmado correctamente");
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
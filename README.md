# sri-firmador-clean

Proyecto Maven desde cero para firmar un XML con un certificado `.p12` usando Apache Santuario.

## Qué hace

- Carga un PKCS12 (`.p12`)
- Busca la primera `PrivateKeyEntry`
- Obtiene la clave privada y el certificado X509
- Firma el XML como firma **enveloped** usando `RSA-SHA256`
- Guarda el XML firmado

## Qué NO hace todavía

Este proyecto **no implementa XAdES-BES completo del SRI**. Genera una firma XML estándar y limpia, útil para validar el flujo del certificado y la firma.

Si luego quieres, se puede extender para acercarlo más al formato exacto del SRI.

## Requisitos

- Java 11 o superior
- Maven

## Compilación

```bash
mvn clean package
```

El jar final queda en:

```bash
target/sri-firmador-1.0.0-jar-with-dependencies.jar
```

## Uso

### Forma corta

```bash
java -jar target/sri-firmador-1.0.0-jar-with-dependencies.jar cert.p12 clave input.xml output.xml
```

### Forma compatible con tu flujo anterior

```bash
java -jar target/sri-firmador-1.0.0-jar-with-dependencies.jar cert.p12 clave input.xml rutaSalida nombreSalida.xml
```

## Ejemplo

```bash
java -jar target/sri-firmador-1.0.0-jar-with-dependencies.jar \
  /var/www/apirsri-pos/public/p12/active.p12 \
  "mi_clave" \
  /var/www/apirsri-pos/public/xml/no-firmado.xml \
  /var/www/apirsri-pos/public/xml \
  firmado.xml
```

## Integración con PHP

Tu llamada actual puede quedarse así:

```php
exec("java -jar $jar $cert $passCert $xml $xmlpath $outxml 2>&1", $ou, $ret);
```

Recuerda seguir usando `escapeshellarg()` para todos los parámetros.

## Notas

- Si el XML tiene requisitos exactos del SRI, este proyecto sirve como base estable para continuar.
- Si quieres, el siguiente paso es adaptar la estructura de firma al formato esperado por el SRI.

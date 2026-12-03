# Inventario de preparación poscuántica

Esta herramienta procesa archivos locales. A partir de un registro CSV y certificados públicos exportados, genera un inventario que puede leer el [planificador de migración](https://github.com/corzosoft/pqc-migration-planner).

## Primeros pasos

Desde una copia del repositorio, con Python 3.10 o posterior en un entorno virtual, ejecute:

```sh
python -m pip install .
pqc-inventory examples/assets.csv --output output/inventory.csv
```

El [registro de ejemplo](examples/assets.csv) contiene tres servicios ficticios. El certificado de la pasarela indica una clave pública RSA de 2048 bits y una firma RSA/SHA-256. El intercambio de claves negociado sigue siendo `unknown` porque no se aportó evidencia de una conexión. Consulte el [inventario esperado](examples/inventory.csv).

Para crear su registro, asigne un `asset_id` único y un nombre de servicio a cada fila. Puede añadir el entorno, el responsable y el proveedor. En `certificate_file`, indique la ruta relativa de un único certificado público PEM o DER dentro del directorio del CSV. Registre un intercambio de claves observado junto con su referencia de evidencia y su fecha ISO en `key_exchange`, `key_exchange_evidence` y `observed_on`. Deje vacíos los datos desconocidos.

El resultado conserva la huella digital, la firma del certificado y las incógnitas. Revise las evidencias con los responsables y mantenga las claves privadas y los registros reales fuera de repositorios públicos. Utilice el archivo resultante como entrada `--inventory` del planificador. [Documentación técnica](README.md).

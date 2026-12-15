# Calculadora de puesta a tierra (SPT)

Sitio estático (sin build ni servidor): `index.html` + `app.js`.

## Uso local
Abre `index.html` en el navegador (o sirve la carpeta con `python -m http.server`).

## Subir a Render
1. Sube todos los archivos al repositorio de GitHub.
2. En Render: New > Static Site, conecta el repositorio.
3. Build Command: vacío. Publish Directory: `.`
4. Render aplica las cabeceras de seguridad definidas en `render.yaml`.

## Seguridad (EVA4)
- CSP estricta (`<meta>` y cabecera), sin scripts inline.
- Toda salida de datos del usuario se codifica (`esc()`); los datos de `localStorage` se validan y los resultados se recalculan.
- La librería XLSX se carga solo al importar y con verificación SRI. Comprueba el hash con `bash tools/verificar-sri.sh`.

## Pruebas
Ver `tests/README.md`. Evidencias en `evidencia/v0` (estado inicial) y `evidencia/v1` (versión remediada).

## Versiones
- `v0.1.0-inicial`: prototipo original.
- `v1.0.0-remediada`: correcciones de los hallazgos CP-F03/F04/F05/F06 y CP-S01..S05.

# Pruebas automatizadas (EVA4)

Requisitos: Node 18+ y Chromium de Playwright.

```
npm install
npx playwright install chromium
node tests/run.js --dir . --label actual --out evidencia/actual
```

Para comparar versiones (estado inicial vs. remediada):

```
git worktree add ../spt-v0 v0.1.0-inicial
node tests/run.js --dir ../spt-v0 --label v0 --out evidencia/v0
node tests/run.js --dir . --label v1 --out evidencia/v1
```

Cada caso guarda una captura (`CP-xxx.png`) y el resumen en `resultados.json`.
Los resultados esperados salen de los requisitos (fórmulas de la guía y OWASP Top 10:2025), no del código.

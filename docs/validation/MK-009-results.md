# MK-009 — Resultados de Validación Externa

| Laboratorio | Versión | Fecha | Entorno | Estado |
|---|---|---|---|---|
| VAmPI | `erev0s/vampi:latest` (`vulnerable=1`) | 2026-12-02 | Docker local, `127.0.0.1:5000` | ✅ BOLA en libros detectado (parcial, ver límites) |
| OWASP crAPI | v1.x | (pendiente) | Docker local | ⏳ Pendiente |

---

## 1. Metodología

VAmPI se levantó en Docker en la máquina del autor (`docker run -p 5000:5000 erev0s/vampi:latest`)
y se escaneó solo en local. Se crearon dos usuarios de prueba (`alice`, `bob`) y se usó su token
Bearer. Se usó la especificación OpenAPI del propio proyecto VAmPI.

```
mantis scan vampi-openapi.json --identity alice --identity bob \
  --base-url http://127.0.0.1:5000 --auth-type bearer \
  --allow-host 127.0.0.1:5000 --i-am-authorized \
  --ownership-field owner=username --max-requests 100 --no-log
```

Solo se ejecutó el modo BOLA de lectura (`BOLA_GET`). No se usó `--sequences`.

## 2. Resultados en VAmPI

| Vulnerabilidad conocida | Detectada | Estado MANTIS | Notas |
|---|---|---|---|
| BOLA al leer libros (`GET /books/v1/{book_title}`) | Sí | `CONFIRMED`, 3 hallazgos | bob lee `bookTitle1` (de name1), `bookTitle24` (de name2) y `bookTitle41` (de admin). Severidad crítica, confianza alta. |
| BOLA en escritura | No evaluado | `OMITTED` | VAmPI no ofrece un endpoint de reinicio, y MANTIS solo prueba escrituras con restauración verificada. |
| Otras vulnerabilidades de VAmPI (inyección SQL, asignación masiva, enumeración de usuarios, etc.) | No aplica | - | Fuera del alcance de MANTIS, que solo busca fallos de autorización. |

## 3. Lo que hubo que ajustar para llegar ahí

El primer intento terminó `INCONCLUSIVE`, no por la API sino por supuestos de MANTIS que no
coincidían con VAmPI:

1. `/me` envuelve la respuesta en `{"data": {...}}`.
2. El dueño se llama `username` en `/me`, `user` en la lista de libros y `owner` en cada libro.
3. La lista de libros viene como `{"Books": [...]}` y su id es `book_title`.
4. El id de la lista de usuarios es `username`, y una opción global no podía cubrir ambos.

Cada punto es ahora una función de MANTIS (`--ownership-field`, lectura de envolturas, id por
nombre del parámetro de la ruta). El caso 2 mostró además un fallo del propio motor: cuando no
encontraba el campo del dueño, terminaba como "sin hallazgos". Ahora termina `INCONCLUSIVE` e
indica los campos que vio.

## 4. Limitaciones observadas

- **Hay que indicar el campo del dueño.** Con `--ownership-field user=username` (el nombre que
  muestra la lista) el resultado fue `INCONCLUSIVE`; hubo que usar `owner=username`. MANTIS no
  adivina nombres de campo.
- **Falsos positivos no medidos.** Solo se corrió contra la configuración vulnerable. Falta un
  escaneo con `vulnerable=0` para comprobar que no marca nada.
- **Sin inicio de sesión automático.** Los tokens de VAmPI duran 60 s por defecto, así que hay
  que obtenerlos justo antes del escaneo.
- **Solo una API de terceros, y una de las más simples.** Un resultado en VAmPI no demuestra
  calidad de detección en APIs reales.
- BFLA y salto de estado no se probaron fuera del lab.

## 5. Pendiente

- Escaneo contra VAmPI con `vulnerable=0` (comprobar que no hay falsos positivos).
- OWASP crAPI (BOLA en vehículos, BFLA en mecánicos).

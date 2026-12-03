# Arquitectura de Security-IA-Outlook

Versión 1.0 — fase 0 (diseño). Este documento recoge las decisiones de arquitectura, los requisitos del servidor y de red, y la estructura del proyecto.

## 1. Contexto y decisiones

| Tema | Situación | Decisión |
|---|---|---|
| Correo | Microsoft 365 / Exchange Online (licencias de pago) | Servicio central con **Microsoft Graph**. No se usa EWS: Microsoft lo está retirando de Exchange Online (bloqueo por fases desde el 1-10-2026, apagado total el 1-4-2027). |
| Tamaño | 40 buzones, ~2.000 correos/día | Un solo servidor sobra. Pico estimado: unos 5 correos/minuto. La cola absorbe ráfagas de cientos. |
| Alojamiento | Servidor propio con proxy inverso y certificado HTTPS válido | Despliegue con Docker Compose en un servidor Linux de la empresa. Todo el análisis se hace dentro de la empresa. |
| ERP | Exportación Excel/CSV de proveedores con IBAN | Importador CSV/XLSX con vista previa y doble aprobación. El conector directo al ERP queda para una fase posterior (interfaz `FuenteProveedores` ya prevista). |
| Filtro existente | Desconocido | Capa **adicional e independiente**. Si existen cabeceras de EOP/Defender, se usan como una señal más, pero nunca se depende de ellas (ver §9). |
| LLM | Descartado en la v1 | Interfaz `AnalizadorSemantico` con implementación nula. Activarlo después será añadir un módulo y un interruptor en la configuración, sin tocar el resto. |
| Alcance | Piloto: compras, administración y finanzas, 2–3 semanas en modo observación | El alcance de los permisos se limita a un grupo de seguridad (`SIA-Buzones`). Ampliar a los 40 buzones = añadir miembros al grupo. |

## 2. Diagrama

```mermaid
flowchart LR
    subgraph M365["Microsoft 365 (nube)"]
        EXO["Exchange Online<br/>buzones del grupo SIA-Buzones"]
        GRAPH["Microsoft Graph"]
    end

    subgraph DMZ["Perímetro de la empresa"]
        PROXY["Proxy inverso HTTPS<br/>solo rutas públicas"]
    end

    subgraph SRV["Servidor Security-IA-Outlook (Docker)"]
        API["api<br/>receptor de avisos + API del complemento"]
        WRK["worker<br/>motor de análisis"]
        SCH["scheduler<br/>suscripciones, recuperación, feeds"]
        ADM["admin<br/>panel web interno"]
        DB[("PostgreSQL<br/>cola + configuración + auditoría")]
    end

    ADDIN["Complemento de Outlook<br/>(clásico, nuevo, OWA)"]
    ADMINS["Administradores<br/>(red interna / VPN)"]

    EXO -- "aviso de correo nuevo" --> GRAPH
    GRAPH -- "POST /graph/notificaciones" --> PROXY --> API
    API -- "encola" --> DB
    DB -- "trabajo" --> WRK
    WRK -- "lee mensaje y adjuntos" --> GRAPH
    WRK -- "PATCH categories + propiedad extendida" --> GRAPH
    SCH -- "crea/renueva suscripciones, delta" --> GRAPH
    ADDIN -- "motivo y botones (token Entra)" --> PROXY
    ADMINS --> ADM --> DB
```

## 3. Flujo de un correo

1. Llega un correo a un buzón del grupo `SIA-Buzones`. Graph envía un aviso (`changeType=created`) a `https://<dominio>/graph/notificaciones`.
2. El servicio `api` comprueba el `clientState` secreto, guarda el aviso en la cola y responde `202 Accepted` en milisegundos. Graph da por entregado un aviso si recibe un 2xx en menos de 3 segundos; si el punto de recepción es lento, Graph retrasa o descarta avisos. Por eso el receptor no hace ningún trabajo pesado.
3. El `worker` toma el trabajo y descarga de Graph las cabeceras, el cuerpo y los adjuntos. Ejecuta el motor de detección (§4) y obtiene una puntuación de 0 a 100 con sus motivos.
4. Según el modo:
   - **Observación** (piloto): solo guarda la puntuación y los motivos en la base de datos.
   - **Activo**: hace PATCH de `categories` del mensaje ("Potencialmente peligroso" o "Correo dudoso") y escribe la explicación en una propiedad extendida del mensaje. Nunca mueve, borra ni modifica el cuerpo.
5. Se guardan solo los metadatos necesarios: identificadores, remitente, dominio, puntuación, motivos y hashes. **No se guarda el cuerpo del correo** salvo en el conjunto de entrenamiento anonimizado (§7).
6. El complemento de Outlook consulta la API con el identificador del mensaje y muestra el motivo, la recomendación y los botones "Es seguro", "Es fraude" y "Avisar a IT".

### Fiabilidad

- **Suscripciones:** una por buzón, sobre `users/{id}/mailFolders('inbox')/messages`. Caducan en menos de tres días, así que el `scheduler` las renueva cada 24 h y atiende las notificaciones de ciclo de vida (`reauthorizationRequired`, `subscriptionRemoved`, `missed`) en `/graph/ciclo-vida`.
- **Recuperación:** el `scheduler` guarda un `deltaLink` por buzón. Al arrancar, tras un aviso `missed`, y cada 15 minutos como red de seguridad, pide a Graph los mensajes nuevos con una consulta delta. Así se analizan también los correos que llegaron mientras el servicio estuvo parado.
- **Idempotencia:** cada mensaje se identifica por `internetMessageId` + buzón. Un aviso duplicado no se analiza dos veces.
- **Reintentos:** backoff exponencial ante errores 429/5xx de Graph, respetando `Retry-After`.
- **Arranque automático:** los contenedores tienen `restart: unless-stopped` y Docker arranca con el sistema. Un chequeo de salud avisa a IT por correo o Teams si algo falla.

## 4. Motor de detección

Cada capa es un módulo independiente que devuelve **señales**: código, peso, texto en español y recomendación. El motor suma, aplica listas y reglas de forzado, y limita el resultado a 0–100.

| Capa | Señales principales |
|---|---|
| **Cabeceras** | SPF/DKIM/DMARC (`Authentication-Results`), desajuste From / Reply-To / Return-Path, nombre visible de una persona clave o un proveedor con dirección externa, dominio parecido a uno legítimo (distancia de edición, homoglifos, "rn"→"m", IDN/punycode), antigüedad del dominio (RDAP), primer contacto, veredicto de EOP/Defender si existe (SCL, `X-Forefront-Antispam-Report`). |
| **Contenido** | Urgencia, presión o secretismo; peticiones de pago, de cambio bancario o de credenciales; frases típicas de BEC en español e inglés. |
| **IBAN** | Extracción del cuerpo y de los adjuntos (PDF, DOCX, XLSX, imágenes con OCR en español), validación del dígito de control y comparación con las cuentas autorizadas del proveedor del remitente. |
| **Enlaces y QR** | Texto visible ≠ destino real, acortadores, dominios en feeds de phishing, códigos QR en imágenes y PDF. |
| **Adjuntos** | Macros (OLE/VBA), `.html/.htm`, `.iso/.img`, `.lnk`, `.js/.vbs`, doble extensión, ZIP cifrado con la contraseña en el cuerpo. |
| **Modelo ML** | Probabilidad de fraude del clasificador (§7), convertida en una señal ponderada. |
| **LLM (futuro)** | Desactivado. Si se activa, solo se consultará en casos dudosos (40–69) y preferiblemente con un modelo local. |

**Umbrales por defecto** (configurables): ≥70 rojo, 40–69 naranja, <40 sin marca.

**Reglas de forzado:** la lista blanca resta puntos, pero estas señales fuerzan el rojo aunque el remitente sea de confianza, porque las cuentas de proveedores legítimos también pueden ser hackeadas:
- IBAN que no coincide con las cuentas autorizadas del proveedor.
- Fallo de DMARC con política `reject` o `quarantine` del dominio suplantado.
- Adjunto ejecutable o con macros enviado desde un dominio parecido a uno legítimo.

## 5. Permisos en Entra ID (mínimo privilegio)

Registro de aplicación `Security-IA-Outlook`, de tipo **aplicación sin usuario** y autenticación por **certificado** (no secreto):

| Permiso (aplicación) | Para qué |
|---|---|
| `Mail.ReadWrite` | Leer el correo y escribir el campo `categories` y la propiedad extendida. Graph no tiene un permiso más pequeño que permita categorizar. |
| `MailboxSettings.ReadWrite` | Crear en cada buzón las dos categorías con su color (`preset0` rojo, `preset1` naranja) si no existen. |
| `GroupMember.Read.All` | Saber qué buzones pertenecen al grupo `SIA-Buzones` (para crear y quitar suscripciones automáticamente). |

El acceso a buzones **se limita al grupo `SIA-Buzones`** con *RBAC for Applications* de Exchange Online (sustituye a las antiguas Application Access Policies). Así la aplicación no puede leer ningún buzón fuera del grupo, aunque el permiso de Entra sea de todo el tenant. Los comandos exactos irán en la guía de despliegue.

El complemento de Outlook usa un **segundo registro** con permisos delegados (`openid`, `profile`) para identificar al usuario ante la API. El complemento no recibe permisos de correo.

## 6. Tecnología

| Pieza | Elección | Por qué |
|---|---|---|
| Lenguaje | Python 3.12 | El mejor ecosistema para ML, OCR, PDF/DOCX e IBAN, todo en un único lenguaje en el servidor. |
| API y receptor | FastAPI + Uvicorn | Asíncrono (responde a Graph en milisegundos), tipado y con documentación automática. |
| Cola | Tabla en PostgreSQL (`SELECT … FOR UPDATE SKIP LOCKED`) | Con 2.000 correos/día no hace falta Redis ni RabbitMQ: una pieza menos que mantener y respaldar. |
| Base de datos | PostgreSQL 16 | Fiable, transaccional, cifrado de columnas sensibles (IBAN) con `pgcrypto` y clave fuera de la base de datos. |
| Graph | `httpx` + MSAL (certificado) | Control fino de reintentos y throttling, sin dependencias pesadas. |
| Adjuntos | `pdfplumber`, `python-docx`, `openpyxl`, `oletools`, Tesseract OCR (spa+eng), `pyzbar` (QR) | Librerías maduras y locales; nada sale del servidor. |
| IBAN | `python-stdnum` | Valida el dígito de control de todos los países. |
| ML | scikit-learn (modelo base) → modelo multilingüe pequeño (familia XLM-R / multilingual-e5) ajustado y servido con ONNX Runtime en CPU | El modelo base funciona desde el primer día; el multilingüe entiende el español y en CPU analiza en menos de 1 s. |
| Panel de administración | FastAPI + plantillas Jinja2 + htmx, en español | Sencillo, accesible, sin aplicación JavaScript pesada; se sirve solo en la red interna. |
| Complemento | Office Add-in (TypeScript + Office.js) con SSO de Entra | Funciona en el Outlook clásico, el nuevo Outlook y OWA. |
| Despliegue | Docker Compose + script de instalación | Instalación y actualización con un comando; mismo entorno en pruebas y producción. |
| Observabilidad | Logs JSON + endpoint `/salud` + métricas Prometheus (opcional) | Permite que IT lo integre en su monitorización. |

## 7. Modelo de ML y datos propios (resumen)

- **Datos públicos:** Nazario Phishing Corpus, SpamAssassin Public Corpus y Enron como correo legítimo, más feeds de URL maliciosas (PhishTank, OpenPhish, URLhaus). Las licencias, la descarga y la actualización se documentarán en la fase 4.
- **Español:** modelo multilingüe + traducción automática local de una parte del corpus + correo propio.
- **Correo propio:** durante el piloto en observación se recogen correos legítimos de compras, administración y finanzas, **anonimizados** (nombres, emails, IBAN y teléfonos sustituidos por marcadores), con base legal documentada y retención limitada. El reentrenamiento se hace en el propio servidor, fuera de horario.
- **Respuestas de los usuarios:** "Es seguro" y "Es fraude" alimentan una cola de revisión. Nada se aplica a toda la empresa sin la validación de un administrador.

## 8. Servidor: requisitos mínimos

| Recurso | Mínimo (piloto) | Recomendado (40 buzones + reentrenamiento) |
|---|---|---|
| Sistema operativo | Ubuntu Server 24.04 LTS (64 bits) | Igual. También vale Debian 12 o RHEL 9 con Docker. |
| CPU | 4 vCPU x86-64 (con AVX2) | 8 vCPU |
| RAM | 8 GB | 16 GB (el reentrenamiento del modelo multilingüe es lo que más consume) |
| Disco | 100 GB SSD | 200 GB SSD, cifrado (LUKS) |
| Copias de seguridad | Volcado diario de PostgreSQL a un destino externo cifrado | Igual + prueba de restauración trimestral |
| Hora | NTP sincronizado | Igual (los tokens de Microsoft fallan si la hora se desvía) |

No hace falta GPU. Windows Server es posible, pero no recomendado: Docker y Tesseract dan menos problemas en Linux.

## 9. Firewall y proxy inverso (para IT)

### Entrada (de Internet al proxy)

| Origen | Destino | Puerto | Motivo |
|---|---|---|---|
| Microsoft Graph | Proxy → `api` | TCP 443 | Avisos de correo nuevo y de ciclo de vida. |
| Clientes de Outlook (dentro y fuera de la oficina) | Proxy → `api` | TCP 443 | Archivos del complemento y su API (protegida con token de Entra). |

Las IP de origen de Graph están publicadas por Microsoft ("Microsoft Graph Change Notifications", ID 23 en *Other endpoints not included in the Microsoft 365 IP Address and URL Web service*), pero Microsoft avisa de que pueden cambiar sin previo aviso. Hay dos opciones:
- **Recomendada:** abrir el 443 solo para las rutas públicas (abajo). La seguridad la dan el `clientState` secreto, la comprobación de cada aviso contra Graph y el límite de peticiones.
- **Más estricta:** filtrar además por esas IP, con un proceso mensual de actualización de la lista. Si no se mantiene, se perderán avisos (la consulta delta cada 15 minutos limita el daño).

### Proxy inverso

- Exponer **solo** estas rutas hacia `api` (puerto interno 8000):
  - `/graph/notificaciones` y `/graph/ciclo-vida` — sin autenticación del proxy (Graph no la admite), solo `POST`.
  - `/addin/` y `/api/addin/` — archivos del complemento y su API.
- **No** exponer el panel de administración (`admin`, puerto interno 8080): solo red interna o VPN.
- TLS 1.2 o superior, certificado válido de una CA pública con la cadena completa.
- Sin inspección TLS ni autenticación del proxy en esas rutas.
- Tiempo de espera ≥ 30 s, tamaño máximo de cuerpo 1 MB, cabecera `X-Forwarded-For` hacia la aplicación.
- Límite de peticiones razonable (p. ej. 50/s por IP) para frenar abusos.

### Salida (del servidor a Internet)

| Destino | Puerto | Motivo |
|---|---|---|
| `login.microsoftonline.com` | 443 | Tokens de Entra ID. |
| `graph.microsoft.com` | 443 | Leer correo y escribir categorías. |
| Servidores RDAP (`rdap.org` y registros) | 443 | Antigüedad de dominios. |
| Feeds de URL maliciosas (PhishTank, OpenPhish, URLhaus) | 443 | Actualización diaria. |
| Registro de contenedores y paquetes (Docker Hub / GHCR, PyPI) | 443 | Instalación y actualizaciones. |
| Servidor SMTP interno o webhook de Teams | 25/587/443 | Alertas a IT. |

## 10. Cómo comprobar si tenéis Defender for Office 365

Todo tenant de Exchange Online incluye siempre el filtro básico **Exchange Online Protection (EOP)**. Defender for Office 365 (Plan 1 o 2) es un extra. Para saber si lo tenéis:

1. **Centro de administración de Microsoft 365** → *Facturación* → *Sus productos* (o *Licencias*). Buscar "Microsoft Defender for Office 365 (Plan 1/Plan 2)", o planes que lo incluyen: Microsoft 365 Business Premium (Plan 1), Microsoft 365 E5 u Office 365 E5 (Plan 2).
2. **Portal de Defender** (`security.microsoft.com`) → *Correo electrónico y colaboración* → *Directivas y reglas* → *Directivas de amenazas*. Si aparecen **Vínculos seguros** (Safe Links) y **Datos adjuntos seguros** (Safe Attachments), hay Defender for Office 365.
3. **PowerShell** (lectura):
   ```powershell
   Connect-MgGraph -Scopes "Organization.Read.All"
   Get-MgSubscribedSku | ForEach-Object {
     $_.ServicePlans | Where-Object ServicePlanName -in "ATP_ENTERPRISE","THREAT_INTELLIGENCE" |
       Select-Object @{n="Licencia";e={$_.SkuPartNumber}}, ServicePlanName, ProvisioningStatus
   }
   ```
   `ATP_ENTERPRISE` = Plan 1; `THREAT_INTELLIGENCE` = Plan 2.

En cualquier caso, este sistema funciona igual: es una capa adicional centrada en lo que los filtros genéricos detectan peor (BEC, cambios de IBAN, suplantación de proveedores habituales).

## 11. Piloto y ampliación

1. Crear el grupo de seguridad `SIA-Buzones` con los buzones de compras, administración y finanzas.
2. Desplegar en **modo observación**: se analiza y registra, pero no se marca nada.
3. Durante 2–3 semanas: revisar en el panel los correos que habrían sido rojos o naranjas y etiquetarlos (acierto / falso positivo). El panel mostrará precisión y falsos positivos por departamento con cada combinación de umbrales.
4. Ajustar umbrales y pesos, y pasar a **modo activo** en el piloto.
5. Ampliar: añadir el resto de buzones al grupo `SIA-Buzones`. El `scheduler` detecta los miembros nuevos y crea sus suscripciones y categorías automáticamente. Se recomienda una semana de observación para los nuevos departamentos.

## 12. Privacidad y RGPD (resumen)

- Todo el análisis se hace en el servidor propio. No se envía contenido de correo a terceros. Las únicas consultas externas son de dominios y URL (RDAP y feeds); nunca del contenido.
- Se guardan solo metadatos y motivos. Retención por defecto: 90 días para los análisis y 1 año para la auditoría (configurable).
- Cifrado en tránsito (TLS) y en reposo (disco cifrado + IBAN cifrados a nivel de columna).
- Base legal propuesta: interés legítimo en la seguridad de la red y la prevención del fraude (art. 6.1.f y considerando 49 del RGPD), con evaluación de impacto (EIPD) e información a la plantilla. La revisará vuestro DPO.

## 13. Estructura del proyecto

```
security-ia-outlook/
├── README.md
├── docs/
│   ├── arquitectura.md            ← este documento
│   ├── despliegue.md              (fase 7) guía para IT
│   ├── manual-usuario.md          (fase 7) una página para empleados
│   ├── riesgos.md                 (fase 7)
│   └── rgpd.md                    (fase 7) base legal, retención, EIPD
├── backend/
│   ├── pyproject.toml
│   ├── sia/
│   │   ├── config.py              configuración (variables de entorno + BD)
│   │   ├── db/                    modelos, migraciones (Alembic), cola
│   │   ├── graph/                 cliente Graph, suscripciones, delta, categorías
│   │   ├── api/                   receptor de avisos + API del complemento
│   │   ├── worker/                consumo de la cola y orquestación del análisis
│   │   ├── scheduler/             renovación, recuperación, feeds
│   │   ├── deteccion/
│   │   │   ├── motor.py           combina señales, listas y forzados
│   │   │   ├── cabeceras.py
│   │   │   ├── contenido.py
│   │   │   ├── iban.py
│   │   │   ├── enlaces.py
│   │   │   ├── adjuntos.py
│   │   │   ├── ml.py
│   │   │   └── semantico.py       interfaz LLM (desactivada en la v1)
│   │   ├── extraccion/            texto de PDF, DOCX, XLSX, OCR, QR
│   │   ├── admin/                 panel web (plantillas + rutas)
│   │   └── explicaciones/         textos en español para el usuario
│   └── tests/
│       ├── correos/               correos de prueba .eml (ES/EN, BEC, legítimos)
│       └── ...
├── ml/
│   ├── datasets/                  scripts de descarga (no se suben los datos)
│   ├── entrenar.py
│   ├── incorporar_correos.py      recogida y anonimización de correo propio
│   └── evaluar.py                 precisión, recall, FPR por departamento
├── addin/                         complemento de Outlook (TypeScript)
│   ├── manifest.xml
│   └── src/
└── deploy/
    ├── docker-compose.yml
    ├── .env.ejemplo
    ├── instalar.sh
    └── entra/                     scripts de registro de la app y RBAC
```

## 14. Fases

| Fase | Contenido |
|---|---|
| 0 | Arquitectura (este documento). |
| 1 | Esqueleto, base de datos, cliente Graph, suscripciones, recuperación delta, creación de categorías, cola, worker y **modo observación** de punta a punta. |
| 2 | Motor de reglas: cabeceras, contenido, IBAN, enlaces, adjuntos, explicaciones en español. Correos de prueba. |
| 3 | Panel de administración: listas, cuentas bancarias con doble aprobación, personas clave, importación CSV/XLSX, estadísticas, auditoría, roles. |
| 4 | ML: descarga de datasets, entrenamiento, incorporación de correo propio, evaluación. |
| 5 | Complemento de Outlook y botones de respuesta. |
| 6 | Calibración del piloto y paso a modo activo. |
| 7 | Instalador, guía de despliegue, manual de usuario, RGPD, riesgos y limitaciones. |

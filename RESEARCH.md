# AISentinel — Investigación de Mercado y Análisis Competitivo

> **Objetivo:** Comprender el panorama actual de herramientas DevSecOps, el ecosistema de seguridad de IA, y identificar la oportunidad de posicionamiento como el "4to pilar" de seguridad en pipelines de CI/CD con foco en AI.

---

## 1. Panorama DevSecOps Actual: Las 3 Herramientas Existentes

### 1.1 Trivy (Aqua Security)

**Qué hace:** Escáner de vulnerabilidades open-source para contenedores, imágenes Docker, repositorios Git, e IaC (Terraform, CloudFormation).

**Cómo se integra en CI/CD:**
- GitHub Actions, GitLab CI, Jenkins, Azure DevOps
- CLI simple: `trivy image myapp:latest`
- Escaneo en minutos, salida en JSON/SARIF
- Bloqueo automático de builds si hay CVEs críticos

**Modelo de negocio:**
- Community: Gratuito (open-source, Apache 2.0)
- Trivy Enterprise: Comercial, pricing por nodos/desarrolladores

**Fortalezas:**
- Extremadamente rápido y ligero
- Amplia cobertura: containers, filesystem, IaC, secrets
- Comunidad enorme, bien mantenida
- Integración nativa con GitHub (Dependabot alternatives)

**Debilidades:**
- No analiza código fuente (SAST) en profundidad
- No tiene análisis semántico de código
- No cubre seguridad de modelos IA

---

### 1.2 Fortify (OpenText, ex-Micro Focus)

**Qué hace:** Herramienta empresarial de análisis de seguridad estático (SAST) y dinámico (DAST). Analiza código fuente buscando vulnerabilidades de seguridad.

**Cómo se integra en CI/CD:**
- Plugins para Jenkins, Azure DevOps, GitLab
- Fortify on Demand (SaaS) o self-hosted
- ScanCentral para escaneo distribuido
- Reportes detallados con CWE references

**Modelo de negocio:**
- Enterprise licensing (por desarrollador o por núcleo)
- Precio alto: ~$60K-$200K+ anuales para enterprise
- Fortify on Demand: por aplicación escaneada

**Fortalezas:**
- Análisis SAST muy profundo y preciso
- 20+ lenguajes soportados
- Cumplimiento normativo (OWASP, CWE, NIST)
- DAST complementario
- Referencia de industria en Fortune 500

**Debilidades:**
- Complejidad de configuración
- Costo prohibitivo para startups/medianas empresas
- Lento en repositorios grandes
- Curva de aprendizaje empinada
- No cubre IA/ML security

---

### 1.3 SonarQube (SonarSource)

**Qué hace:** Plataforma de inspección continua de código. Analiza calidad, bugs, vulnerabilidades de seguridad, y code smells.

**Cómo se integra en CI/CD:**
- Plugins para virtually todos los CI systems
- SonarQube Server (self-hosted) o SonarCloud (SaaS)
- Quality Gates para bloquear builds
- GitHub/GitLab PR decoration (comentarios automáticos)

**Modelo de negocio:**
- Community Edition: Gratuito (open-source LGPL)
- Developer Edition: ~$150/año
- Enterprise: ~$20K+/año
- Data Center: ~$100K+/año
- SonarCloud: SaaS, pricing por líneas de código

**Fortalezas:**
- Métricas comprehensivas (DORA, reliability, security)
- 30+ lenguajes
- Interface amigable y dashboards
- Quality Gates como estándar de industria
- Code Review automatizado

**Debilidades:**
- Consume recursos significativos
- Configuración compleja para grandes equipos
- Versiones Enterprise son caras
- No cubre seguridad de IA/LLMs

---

### 1.4 Caso Wix vs Sysdig

**Contexto:** Wix migró de Sysdig (runtime security para contenedores) a soluciones propias.
- **Motivación:** Necesidad de mayor control, reducción de costos, y personalización específica para su escala
- **Lección:** Las grandes empresas eventualmente quieren personalización profunda
- **Implicación para nosotros:** Si logramos cubrir un nicho que las herramientas existentes no cubren, las empresas estarán dispuestas a migrar

---

## 2. Estado del Arte en Seguridad de IA

### 2.1 OWASP LLM Top 10 (2025)

El estándar de referencia para vulnerabilidades de LLMs:

| # | Vulnerabilidad | Descripción | Impacto |
|---|---------------|-------------|---------|
| LLM01 | Prompt Injection | Manipulación de inputs para eludir restricciones | Crítico |
| LLM02 | Sensitive Information Disclosure | Fuga de datos sensibles a través del modelo | Alto |
| LLM03 | Supply Chain Vulnerabilities | Vulnerabilidades en modelos/datasets pre-entrenados | Alto |
| LLM04 | Data and Model Poisoning | Envenenamiento de datos de entrenamiento/fine-tuning | Crítico |
| LLM05 | Improper Output Handling | No sanitizar output del modelo antes de usarlo | Alto |
| LLM06 | Excessive Agency | Permisos excesivos del sistema de IA | Medio |
| LLM07 | System Prompt Leakage | Exposición del system prompt | Medio |
| LLM08 | Vector and Embedding Weaknesses | Vulnerabilidades en RAG pipelines | Alto |
| LLM09 | Misinformation | Generación de información falsa con confianza | Medio |
| LLM10 | Unbounded Consumption | Abuso de recursos computacionales | Medio |

### 2.2 Herramientas Existentes en Seguridad de IA

#### Detección de Inyección de Prompts

| Herramienta | Tipo | Cobertura | Limitaciones |
|------------|------|-----------|-------------|
| **Rebuff** | OSS (Python) | Detección heurística + ML | Solo detección, sin prevención completa |
| **Lakera Guard** | Comercial | Detección en tiempo real | Costo alto para uso intensivo |
| **LLM Guard** | OSS (Python) | Validación de I/O | Necesita customización por caso |
| **Llama Guard (Meta)** | OSS | Clasificación de contenido | Limitado a ciertos modelos |
| **Protect AI** | Comercial | Escaneo de modelos | Precio enterprise |

#### Frameworks de Guardrails

| Framework | Enfoque | Fortaleza | Debilidad |
|-----------|---------|-----------|-----------|
| **NVIDIA NeMo Guardrails** | Control de conversación | Configurable con código | Complejo de configurar |
| **Guardrails AI** | Validación de output | Declarativo (RAIL format) | Overhead significativo |
| **Llama Guard** | Clasificación de riesgo | Rápido, del mismo ecosistema | Limitado a Meta models |
| **Azure AI Content Safety** | Filtro de contenido | Integrado con Azure | Vendor lock-in |
| **AWS Bedrock Guardrails** | Policy-based | Integrado con AWS | Vendor lock-in |

#### Model Security / Supply Chain

| Herramienta | Qué hace | Estado |
|------------|---------|--------|
| **Protect AI Guardian** | Escaneo de modelos ML para malware | Comercial, early stage |
| **Hugging Face Safetensors** | Formato seguro para modelos | Adopción creciente |
| **ModelScan (Protect AI)** | Escaneo estático de modelos | OSS, limitado |
| **Ollama** | Local model serving | No tiene security scanning |
| **LangSmith** | Observabilidad de LLM apps | No es security-focused |

### 2.3 Brechas de Mercado Identificadas

#### 🔴 Brecha 1: No existe "Trivy para AI"
- Trivy escanea containers → **Nadie escanea prompts, modelos o pipelines de IA con la misma facilidad**
- Las herramientas de AI security son fragmentadas y específicas
- **Oportunidad:** Una herramienta unificada que escanee todo el stack de IA

#### 🔴 Brecha 2: No hay integración CI/CD nativa para AI Security
- Trivy/Fortify/Sonar se integran nativamente en pipelines
- Las herramientas AI security son mainly libs Python sin integración CI/CD
- **Oportunidad:** Un CLI + GitHub Action + GitLab CI que funcione como Trivy pero para AI

#### 🔴 Brecha 3: No hay Quality Gates para AI
- SonarQube tiene Quality Gates para código
- **No existe equivalente para AI** (¿está el prompt seguro? ¿el modelo tiene vulnerabilidades?)
- **Oportunidad:** Definir el estándar de "AI Quality Gate"

#### 🔴 Brecha 4: Gobernanza de IA no resuelta para DevSecOps
- El EU AI Act requiere documentación y auditoría de sistemas de IA
- No hay herramienta que genere esta documentación automáticamente
- **Oportunidad:** Compliance automation para AI systems

#### 🔴 Brecha 5: Prevención vs. Detección
- La mayoría de herramientas solo detectan (post-hoc)
- Falta herramientas que prevengan proactivamente
- **Oportunidad:** Shift-left para AI security

---

## 3. Tendencias del Mercado y Regulatorio

### 3.1 EU AI Act
- **Clasificación de riesgo** obligatoria para sistemas de IA
- **Requisitos estrictos** para IA de alto riesgo
- **Sanciones:** Hasta 7% del volumen de negocios global o €35M
- **Timeline:** Aplicación progresiva 2025-2027
- **Oportunidad:** Herramienta que ayude al compliance automático

### 3.2 NIST AI Risk Management Framework (AI RMF)
- Marco de referencia para gestión de riesgos de IA
- Funciones: Gobernar, Mappear, Medir, Gestionar
- **Oportunidad:** Mapear nuestro producto a estas funciones

### 3.3 Adopción Empresarial
- 87% de empresas tech usan IA para desarrollo
- 60% tienen políticas informales (sin herramientas)
- El mercado de AI Security crece a ~35% CAGR
- **TAM estimado (2027):** $15-20B (AI Security tools)

### 3.4 Tendencias Clave
1. **Shift-left para AI:** Detectar problemas antes de deploy
2. **AI Bill of Materials (AI-BOM):** Inventario de modelos y datasets
3. **Red Teaming automatizado:** Pruebas de seguridad de LLMs
4. **Prompt Engineering como practice formal:** Requiere herramientas
5. **Multi-model:** Empresas usan múltiples LLMs, necesitan visibilidad

---

## 4. Análisis Competitivo: Mapa de Posicionamiento

```
                    PROFUNDIDAD DE ANÁLISIS
                           ↑
                           |
            Fortify ●      |      
                           |        ● AISentinel (target)
                           |
        SonarQube ●        |
                           |
                           |  ● Protect AI
                           |
         Trivy ●           |
                           |
            ● Rebuff       |
            ● LLM Guard    |
                           |
    ───────────────────────┼──────────────────→  FOCO EN AI
         No AI             |         AI Only
                           |
```

**Posición objetivo de AISentinel:**
- **Eje X:** Enfoque 100% en AI (no código general)
- **Eje Y:** Profundidad de análisis comparable a Fortify/Sonar
- **Diferenciación:** La primera herramienta DevSecOps dedicada a AI

---

## 5. Naming y Branding

### Nombre del Producto: **AISentinel**
- "AI" → Claro sobre el dominio
- "Sentinel" → Guardián, protector, vigilante
- **Tagline:** "The DevSecOps Scanner for AI"
- **Alternativas consideradas:**
  - AIGuard → Genérico
  - PromptForge → Muy enfocado en prompts
  - LLMShield → Muy enfocado en LLMs
  - AIForge → Conflicto con Forge de GitHub
  - **AISentinel** → Ganador ✅

---

## 6. Referencias y Fuentes

1. OWASP Foundation - LLM Top 10 (2025)
2. NIST AI Risk Management Framework (AI RMF 1.0)
3. EU AI Act (Regulation 2024/1689)
4. Trivy Documentation (aquasecurity.github.io)
5. Fortify Documentation (www.microfocus.com)
6. SonarQube Documentation (docs.sonarsource.com)
7. Protect AI Research Papers
8. Gartner - "AI TRiSM" Market Guide (2024)
9. Forrester - "AI Security" Wave (2024)
10. Lakera AI - "State of AI Security" Report (2024)

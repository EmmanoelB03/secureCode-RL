# Correção do overfitting do classificador

Data: 30 de novembro de 2026. Branch `fix-classificador`, criada a partir de `qlearning`.

## Diagnóstico

O classificador servido (`supervised-2`) era um LinearSVC sobre TF-IDF de palavras do
código normalizado. Ele **decorava o estilo do OWASP Benchmark**:

- Na curva de aprendizado, o F1 de treino é **1,00 em todos os tamanhos** (67 a 338
  arquivos), enquanto a validação fica em 0,82–0,90.
- Ele não transfere: F1 **0,000 no CodeDNA** (marcou tudo como seguro) e **0,475 no
  CyberNative** (31 dos 45 vulneráveis perdidos).

Causas:

1. **Composição do OWASP:** 72% dos 454 arquivos são CWE-330 (aleatoriedade). Há só
   **5 positivos de SQLi e 13 de injeção de comando**, que são justamente as CWEs das
   bases externas.
2. **Código gerado por template:** 26 grupos de fluxo, com os mesmos nomes, rotas e
   boilerplate. O TF-IDF aprende tokens como `bar`, `RESPONSE` e `helpers.utils`, que
   não existem em outros projetos (similaridade média de 0,83 entre o teste e o treino).
3. **Representação:** as palavras descrevem o estilo, não o mecanismo. A diferença entre
   `execute(f"... {x}")` e `execute("... ?", (x,))` vira um detalhe diluído em
   milhares de atributos.

## Correção

`training/abstract_features.py` passa a extrair **atributos de sink**, independentes de
nomes e estilo, a partir da AST:

- **Sinks:** SQL (`execute*`), comando (`os.system`, `subprocess` com `shell=True` ou
  argv que invoca `sh -c`) e `eval`/`exec`.
- **Formato do argumento:** dinâmico (f-string, concatenação, `%`, `.format`),
  estático (constante, lista) ou opaco.
- **Taint simples:** entrada (`request`, `input`, `argv`, parâmetros da função)
  propagada por atribuições, contêineres (`lst.append(x)`, `conf.set(.., x)`), `for`
  e `with`. `len`/`int` e listas de placeholders constantes não propagam taint.
- **Outras CWEs do escopo:** `random.*` versus `secrets`/`SystemRandom`, e
  `set_cookie(secure=...)`.
- **Atributos gerais** (`INJ_DYN_TAINT`, `INJ_STATIC_CLEAN`, `SAFE_API`) para que o peso
  aprendido num sink (SQL no OWASP) valha para outro (comando).
- Se o parser não lê o arquivo, há um fallback por regex.

O modelo continua sendo um **LinearSVC** treinado (C escolhido só na validação), agora
sobre cerca de 30 atributos interpretáveis. Os pesos ficam em
`artifacts/supervised/model.json` → `feature_weights`. Exemplos: `RAND_WEAK` +1,25,
`COOKIE_INSECURE` +0,94, `INJ_DYN_TAINT` +0,30, `SAFE_API` −0,24 e `RAND_STRONG` −0,99.
Sem nenhum ponto sensível, a API responde **inconclusivo**.

## O modelo novo ainda está overfitado?

Script: `training/sink_model_check.py`. Resultados em
`artifacts/supervised/sink_model_check.json`.

| | TF-IDF palavras (antigo) | Atributos de sink (novo) |
|---|---:|---:|
| CV agrupada (4 folds): treino / validação / teste | 0,973 / 0,927 / 0,929 | 0,913 / 0,906 / 0,899 |
| Diferença treino − validação | +0,047 | **+0,008** |
| Curva de aprendizado, treino/validação, 338 arquivos | 1,00 / 0,90 | 0,91 / 0,88 |
| OWASP teste (53) | 0,919 | **0,952** (20 TP, 0 FN, 2 FP) |
| CodeDNA (21) | 0,000 | **0,706** (6 TP, 3 FN, 2 FP) |
| CyberNative (90) | 0,475 | **0,900** (45 TP, 0 FN, 10 FP) |
| PyVul CWE-78/89 (98) | 0,472 (80 tokenizáveis) | 0,286 (98 avaliados) |

**Conclusão:** o modelo novo **não está overfitado**. Treino, validação e teste ficam a
menos de 0,015 um do outro, e a curva de aprendizado é plana: mais dados do OWASP não
mudariam o resultado. Com poucos atributos e regularização forte (C=0,1), o modelo não
tem como decorar. O que resta é viés: no OWASP há erros nas CWE-94/78 que dependem de
fluxo de dados preciso (chave de dicionário, `pop` de lista), e o taint simplificado não
resolve isso.

No OWASP, o modelo antigo tem F1 um pouco maior na CV (0,929 contra 0,899), porque
"decorar o benchmark" funciona dentro do próprio benchmark. Fora dele, o ganho é grande.

## Limites (dizer na apresentação)

- **PyVul:** na maioria dos trechos, o sink nem aparece. A correção está em outra
  função (validação, escape, configuração de framework). Um classificador por trecho
  não consegue resolver isso; é descompasso de **unidade e rótulo**, não overfitting.
- **Falsos positivos externos:** SQL dinâmico montado só com placeholders ou colunas
  de allowlist (10 FP no CyberNative). O OWASP não tem esse padrão, então o modelo nunca
  aprendeu que ele é seguro.
- **Avaliação pós-hoc:** CodeDNA, PyVul e CyberNative já tinham sido examinados, e a
  lista de sinks usa conhecimento geral de segurança. Os números externos são
  evidência, não confirmação independente. Não ajustei nada para corrigir os erros
  externos que encontrei, porque isso seria overfitting às bases externas.
- Os scripts antigos (`external_probe.py`, `pyvul_probe.py`, `cybernative_probe.py`,
  `current_suite.py`, `fit_reference.py`) avaliam o modelo antigo, que agora está em
  `artifacts/supervised/legacy/`.

## Reprodução

```bash
python3.11 -m venv .venv && .venv/bin/pip install -r requirements.lock.txt -r requirements.supervised.txt
.venv/bin/python scripts/prepare_dataset.py
# clones externos em datasets/raw/ nos commits fixados em docs/generalizacao-modelo.md
.venv/bin/python training/sink_model_check.py   # diagnóstico de overfitting
.venv/bin/python training/abstract_probe.py     # comparação de representações
.venv/bin/python training/fit_supervised.py     # modelo servido
.venv/bin/python -m pytest -q backend/tests     # 75 testes passam
```

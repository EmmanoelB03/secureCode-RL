# Base para a apresentação — SecureCode RL

Atualizado em 29 de novembro de 2026. Este roteiro reúne a história, os números
e os limites que devem aparecer nos slides da disciplina de IA. É uma base para
montar a apresentação, não uma afirmação de que o sistema detecta ou corrige
qualquer vulnerabilidade Python.

## Mensagem central

Construímos uma aplicação local que **analisa código Python** e propõe algumas
**correções restritas**. Investigamos duas tarefas de IA diferentes:

1. **Detecção:** classificador TF-IDF + LinearSVC para estimar se um arquivo
   contém vulnerabilidade. Também comparamos regressão logística, MLP e outros
   modelos. Fora do domínio conhecido, a API pode usar indícios AST ou
   responder “inconclusivo”.
2. **Seleção de correções:** Q-Learning tabular escolhe ações em um ambiente
   com transformações e validação local. Ele não descobre sozinho como
   reescrever código. Na API, regras gerais também atendem padrões fora do
   escopo restrito da política.

O resultado positivo é uma aplicação reproduzível, com avaliação por grupos,
comparação com baselines e testes externos. O limite principal é que **o bom
resultado no OWASP não se transfere automaticamente para outros projetos**.

## Sequência sugerida de slides

### 1. Problema e pergunta de pesquisa

**No slide:** “É possível detectar vulnerabilidades e selecionar reparos
locais em código Python com modelos simples de IA?” Mostrar um exemplo curto
de SQL ou comando construído com entrada externa.

**Na fala:** revisão manual é importante, mas ferramentas podem ajudar a
priorizar indícios e propor mudanças delimitadas. O sistema não executa o
código enviado e não certifica segurança completa.

**Visual:** trecho “antes/depois” de um dos arquivos em `examples/vulneraveis/`.
Evitar usar o exemplo de comando para afirmar que o Q-Learning aprendeu CWE-78;
essa correção vem das regras gerais da API.

### 2. O que o sistema faz

**No slide:** duas trilhas, “classificar” e “propor reparo”.

```mermaid
flowchart LR
    A[Arquivo Python] --> B[FastAPI]
    B --> C[TF-IDF + LinearSVC]
    B --> D[Indícios AST / Bandit]
    B --> E[Q-Learning tabular]
    E --> F[Transformações restritas]
    B --> G[Regras gerais]
    F --> H[Validação local AST]
    G --> H
    C --> I[Interface SvelteKit]
    D --> I
    H --> I
```

**Na fala:** classificação e reparo são problemas distintos. O classificador
não gera patches; o Q-Learning escolhe ações de um conjunto pré-implementado.
A validação confirma apenas propriedades locais da edição, não equivalência
funcional do programa inteiro.

### 3. Dados usados e escopo

**No slide:** o OWASP Benchmark Python contém 1.230 casos; selecionamos 454
das cinco CWEs abaixo para o experimento principal.

| CWE | Tema | Casos | Positivos | Negativos | Positivos com reparo restrito |
|---|---|---:|---:|---:|---:|
| 89 | SQL Injection | 16 | 5 | 11 | 5 |
| 78 | Command Injection | 20 | 13 | 7 | 0 |
| 94 | Code Injection | 53 | 20 | 33 | 0 |
| 614 | Cookie sem atributo Secure | 39 | 24 | 15 | 22 |
| 330 | Aleatoriedade insuficiente | 326 | 99 | 227 | 18 |
| **Total** | | **454** | **161** | **293** | **45** |

**Na fala:** “caso positivo” e “caso corrigível automaticamente” são coisas
diferentes. A política Q-Learning tem apenas 45 positivos tratáveis no
protocolo; detectar CWE-78 não significa saber repará-la com essa política.
Origem: [OWASP Benchmark Python](https://github.com/OWASP-Benchmark/BenchmarkPython),
commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`.

### 4. Preparação e desenho experimental

**No slide:** fluxograma “origem → limpeza/grupos → treino → validação →
teste”. Quatro folds separados por grupos de fluxo; cada arquivo aparece
uma vez como teste por semente. O TF-IDF é ajustado apenas no treino de cada
rodada; hiperparâmetros são escolhidos na validação.

**Na fala:** separar grupos reduz a chance de variantes muito parecidas
atravessarem treino e teste. O agrupamento foi construído por heurística AST;
não equivale a projetos independentes. O corpus já havia sido inspecionado,
então essa avaliação é exploratória.

### 5. Treinamento do Q-Learning

**No slide:** agente tabular, estado discreto, sete ações e episódios de até
seis passos. Hiperparâmetros: `alpha=0,1`, `gamma=0,95`, exploração epsilon
decrescente e **10.000 episódios** por treino. Foram **4 folds × 3 sementes
= 12 treinamentos** para a avaliação principal. A aplicação usa um checkpoint
demonstrativo selecionado pela validação, semente 42.

**Na fala:** o estado contém alertas, último resultado, passos restantes,
validação pendente, status e aplicabilidade de transformações; não contém ID
nem rótulo oficial. As ações incluem corrigir, validar e parar, mas as
transformações restritas efetivas cobrem SQL, cookie e aleatoriedade.
`FIX_COMMAND_INJECTION` aparece na lista de ações, porém não possui reparo
restrito treinável nesse ambiente.

### 6. Resultado do Q-Learning

**No slide:** comparação fora do treino, agregada dos quatro folds. As três
sementes deram 45 correções validadas dos 45 casos tratáveis.

| Política | Correções / tratáveis | Correções / 161 positivos | Alterações indevidas / negativos | Ações médias | Recompensa média |
|---|---:|---:|---:|---:|---:|
| Q-Learning | **45/45** | 28,0% | 0% | 1,584 | -2,905 |
| Regras | **45/45** | 28,0% | 0% | **1,198** | **-0,207** |
| Aleatória | média 6,7% | média 1,9% | 0% | 4,079 | -21,772 |

**Na fala:** o agente aprendeu a selecionar ações nos padrões disponíveis e
superou o acaso, mas **não superou as regras**: mesma cobertura com mais ações
e recompensa pior. “45/45” é sobre os casos tratáveis, não sobre os 161
positivos. Sem transformação segura para CWE-78/94, não afirmamos reparo
dessas categorias pelo Q-Learning.

**Visual disponível:** `artifacts/plots/cv_correction.png` ou
`artifacts/plots/cv_reward.png`. Conferir o título e a legenda antes de
copiar para o slide.

### 7. Treinamento do classificador

**No slide:** código como texto → normalização → TF-IDF de tokens/bigramas →
classificador binário. Comparações locais: maioria, regras AST, regressão
logística, LinearSVC e MLP. O modelo servido é **LinearSVC**, `C=1`, peso
balanceado. O modelo demonstrativo foi reajustado em **401 arquivos OWASP**
(treino + validação) e tem 53 arquivos no teste local.

**Na fala:** a limpeza remove comentários/docstrings e identificadores
artificiais do benchmark. Um F1 alto no mesmo benchmark não mede, sozinho,
transferência para código de outros projetos.

### 8. Resultado local da classificação

**No slide:** F1 da classe vulnerável nos **454 arquivos**, concatenando
predições externas aos quatro folds.

| Método, código normalizado | Precisão | Recall | F1 vulnerável | FP | FN |
|---|---:|---:|---:|---:|---:|
| Maioria | 0,000 | 0,000 | 0,000 | 0 | 161 |
| Regras AST | 0,803 | 0,938 | 0,865 | 37 | 10 |
| Regressão logística + TF-IDF | 0,856 | 0,957 | 0,903 | 26 | 7 |
| **LinearSVC + TF-IDF** | **0,870** | **0,957** | **0,911** | **23** | **7** |
| MLP + TF-IDF, média de 3 sementes | 0,891 | 0,932 | 0,911 | 18,3 | 11,0 |

**Na fala:** LinearSVC e MLP empataram em F1 local; o MLP trocou menos FP por
mais FN e não trouxe melhoria consistente. O MLP foi investigado depois de
conhecidos os resultados lineares: uma camada de 64 neurônios, três valores
de regularização escolhidos na validação, até 200 iterações e sementes
42/43/44. Em 22 dos 24 reajustes finais ele não convergiu formalmente.
Na separação demonstrativa de 53 arquivos,
o LinearSVC obteve F1 **0,974**; não misturar esse número com o F1 dos quatro
folds, que é a comparação principal.

### 9. Testes externos: a dificuldade de generalizar

**No slide:** três fontes com unidade e estilo diferentes do OWASP.

| Fonte externa | Recorte | LinearSVC OWASP sem retreino |
|---|---:|---|
| [CodeDNA](https://huggingface.co/datasets/Helinity/python-security-benchmark) | 21 exemplos, 9 vulneráveis | previu os 21 como negativos; **9 FN** |
| [PyVul](https://github.com/hongthanh909/Dataset_PyVul) | 98 trechos CWE-78/89; 80 tokenizáveis | nos 80: **15 TP, 26 FN, 13 FP, 26 TN; F1 0,435** |
| [CyberNative DPO v2](https://huggingface.co/datasets/CyberNative/Code_Vulnerability_Security_DPO_v2) | 45 pares vulnerável/corrigido | previu os 90 códigos como negativos; **45 FN** |

**Na fala:** há forte evidência de dependência do domínio OWASP, mesmo sem
grande lacuna treino/validação **dentro** dele. Também há diferenças de
unidade, rótulo e contexto: `SAFE` no PyVul significa corrigido para a CWE
alvo, não “arquivo inteiramente seguro”. Os testes externos são pequenos e
alguns exemplos são relacionados/sintéticos. Não chamar o desempenho local
de “generalização comprovada”.

### 10. Resposta adotada: triagem de domínio e abstenção

**No slide:** o modelo compara o novo código com vetores de treino. Com
similaridade ≥ **0,5**, usa LinearSVC; abaixo disso, uma regra AST pode emitir
alerta e, sem indício, a resposta é **inconclusiva**.

| Fonte | Resultado da versão híbrida da API |
|---|---|
| OWASP, teste local (53) | 19 TP, 1 FN, 0 FP, 33 TN; F1 0,974 |
| CodeDNA (21) | 8 vulneráveis alertados; 1 vulnerável e 12 seguros inconclusivos |
| PyVul (98) | 13 decisões: 7 TP, 5 FP, 1 TN; 67 inconclusivos, 18 incompatíveis |
| CyberNative (90) | 45 vulneráveis alertados; 17 corrigidos alertados, 28 corrigidos inconclusivos |

**Na fala:** abstenção evita transformar ausência de indício em “seguro”, mas
reduz cobertura: no PyVul houve decisão em só **13,3%** das entradas. O limiar
0,5 e a regra AST foram ajustados após inspeção de dados externos; esses
resultados **não são uma confirmação independente**.

### 11. Retreinos e modelos comparados

**No slide:** acrescentamos trechos PyVul ao treino e testamos MLP, SVM RBF,
SGD elastic net e ComplementNB (Naive Bayes complementar). O ajuste inicial
usou **338 OWASP + 50 PyVul**; a escolha usou validações de **63 OWASP + 15
PyVul**; o reajuste final usou **401 OWASP + 65 PyVul**. Foram duas
configurações por família, escolhidas pelo menor macro-F1 entre as duas
validações. Resultados abaixo são dos testes após o reajuste.

| Modelo misto OWASP + PyVul | F1 OWASP (53) | F1 PyVul (15) | F1 CodeDNA (21) | F1 CyberNative (90) |
|---|---:|---:|---:|---:|
| MLP | 0,889 | 0,625 | 0,737 | 0,750 |
| SVM RBF | 0,952 | **0,727** | **0,727** | 0,726 |
| SGD elastic net | 0,857 | 0,500 | 0,625 | **0,846** |
| ComplementNB | 0,370 | 0,696 | 0,621 | 0,667 |

**Na fala:** os ganhos externos vieram com custos. O SVM RBF alertou **34 dos
45** códigos corrigidos no CyberNative; o SGD perdeu 4 de 8 positivos no
PyVul. O MLP misto teve F1 **0,990 no treino** e apenas **0,625/0,667 nas
duas validações**, sinal de sobreajuste clássico. Nenhum candidato foi
implantado. Esta comparação é exploratória: as fontes externas já tinham
sido examinadas antes da escolha das famílias.

### 12. Dificuldades, limites e decisões honestas

**No slide:** quatro caixas curtas:

- **Poucos reparos suportados:** 45/161 positivos OWASP; zero CWE-78/94 no
  ambiente restrito do Q-Learning.
- **Mudança de domínio:** o LinearSVC local não transferiu bem para as três
  fontes externas; os candidatos mistos tiveram muitos FP ou FN.
- **Dados e rótulos:** arquivo OWASP versus trecho PyVul; 18 trechos PyVul
  não tokenizáveis; grupos externos pequenos ou correlacionados.
- **Validação limitada:** transformação AST certifica só a mudança local;
  não prova equivalência funcional, ausência de outras falhas ou segurança
  do programa inteiro.

**Na fala:** a versão atual foi mantida porque nenhum modelo alternativo foi
melhor de forma consistente. O experimento é válido para a disciplina por
mostrar treinamento, baselines, erros, avaliação externa e decisões técnicas
fundamentadas, sem prometer um detector perfeito.

### 13. Demonstração e conclusão

**Demonstração sugerida:** abrir a página principal; analisar um exemplo
OWASP; mostrar a previsão supervisionada separada dos alertas AST; pedir
reparo; comparar código antes/depois e a validação local. Depois mostrar
`/dashboard` com os resultados históricos. Se usar
`examples/vulneraveis/03_command_injection.py`, explicar que **as regras
gerais**, e não o Q-Learning, corrigem os comandos. A API pula a política
nesse caso porque nenhuma transformação restrita se aplica.

**Última frase sugerida:** “Obtivemos bons resultados no benchmark e
identificamos precisamente onde eles deixam de se sustentar. O próximo passo
é avaliar modelos e reparos em projetos novos, com rótulos revisados e
grupos independentes.”

### Ensaio da demonstração

Iniciar API e frontend conforme o [README](../README.md) e testar `/`,
`/dashboard`, `/api/v1/health`, análise e reparo antes da apresentação. A
reprodução de referência usa **Python 3.11**. Neste ambiente de desenvolvimento
com Python 3.14, a versão instalada do Bandit retornou erro de varredura;
portanto, conferir essa integração na máquina da demonstração e não usar sua
saída como evidência principal. A demonstração deve priorizar a previsão do
classificador, os alertas AST e o reparo com validação local.

## Perguntas prováveis da banca

**“O modelo está overfittado?”** O LinearSVC não tem grande lacuna clássica
entre treino e validação OWASP, mas perde desempenho em outras fontes:
dependência do domínio. O MLP misto tem também lacuna clássica de treino
versus validação. Os experimentos não isolam uma única causa para a queda.

**“Por que não usar o SVM RBF ou SGD no lugar do atual?”** Eles melhoraram
algumas métricas externas, mas o SVM RBF gerou muitos falsos positivos e o
SGD perdeu desempenho em outras fontes. A versão servida também pode se
abster, enquanto esses candidatos sempre decidem nos casos tokenizáveis.

**“O Q-Learning corrige CWE-78?”** Não no ambiente treinado. A ação existe
na lista, mas não tem transformação restrita implementada. A API usa regras
gerais para alguns padrões de comando fora do escopo da política.

**“45/45 significa que o programa está seguro?”** Não. São os 45 positivos
com transformação restrita disponível no corpus. A validação é local e não
certifica comportamento completo ou todas as vulnerabilidades.

**“Esses testes externos provam generalização?”** Não. Eles evidenciam a
falha de transferência e ajudam a comparar hipóteses. Como foram vistos
durante os experimentos, uma confirmação requer novos projetos reservados
antes de escolher modelo, limiar e regras.

## Fontes para conferir antes de montar os slides

- [Resultados do Q-Learning](results.md): cobertura por CWE, quatro folds,
  baselines e interpretação das recompensas.
- [Protocolo do agente](expansion.md): ações, propriedades validadas, grupos e
  limites da comparação.
- [Resultados supervisionados](supervised-results.md): métricas por fold e
  comparação original entre LinearSVC, regressão logística, AST e MLP.
- [Generalização do classificador](generalizacao-modelo.md): avaliação externa,
  triagem de domínio e distinção entre overfitting local e mudança de domínio.
- [Treinamentos MLP e PyVul](treinamentos-mlp-pyvul.md): grades, seleções,
  matrizes de confusão e repetições por semente.
- `artifacts/metrics/cross_validation.json`,
  `artifacts/supervised/evaluation.json` e
  `artifacts/supervised/alternative_models.json`: registros primários das
  métricas. `artifacts/plots/` contém gráficos já produzidos.

Manter nos slides os denominadores junto dos percentuais, distinguir
**classificação** de **reparo** e identificar resultados **pós-hoc**.

# Treinamentos de MLP e retreinos com PyVul

Registro consolidado dos experimentos de classificação de código Python do
SecureCode RL, atualizado em 28 de novembro de 2026. O alvo é identificar
possíveis vulnerabilidades; a política Q-Learning de **reparo** é outro modelo
e não foi retreinada nestes experimentos.

## Resumo dos resultados

- O primeiro MLP, treinado **somente no OWASP**, obteve F1 médio de **0,911**
  para a classe vulnerável nos quatro testes agrupados de código normalizado.
  O LinearSVC de referência obteve **0,911** no mesmo protocolo. Com código
  bruto, o MLP caiu para **0,756**.
- O LinearSVC original, sem PyVul no treino, obteve F1 **0,435** nos 80
  trechos PyVul tokenizáveis. Isso motivou os retreinos com dados externos.
- Misturar OWASP e PyVul aumentou a detecção em fontes externas, mas também
  gerou falsos positivos. No teste PyVul de 15 trechos, o primeiro LinearSVC
  misto de palavras obteve F1 **0,600** e marcou **6 de 7** controles `SAFE`
  como vulneráveis.
- O MLP misto escolhido por validação obteve F1 **0,625** no teste PyVul,
  **0,737** no CodeDNA e **0,750** no CyberNative, mas teve F1 **0,990** no
  treino de seleção contra **0,625/0,667** nas validações OWASP/PyVul: há
  evidência de **sobreajuste clássico nessa configuração**.
- Nenhum dos modelos mistos demonstrou bom equilíbrio nas quatro fontes. Os
  modelos reajustados estão guardados como candidatos; **a API continua usando
  o LinearSVC original com triagem de domínio e regra AST**.

## Dados, rótulos e protocolo

| Fonte | Unidade usada | Papel nos experimentos | Quantidade relevante |
|---|---|---|---:|
| [OWASP Benchmark Python](https://github.com/OWASP-Benchmark/BenchmarkPython) | arquivo gerado | treino, validação e teste local; primeiro MLP | 454 arquivos |
| [Dataset_PyVul v2](https://github.com/hongthanh909/Dataset_PyVul) | trecho de função antes/depois de correção | teste externo inicial e, depois, treino/validação/teste misto | 98 linhas CWE-78/89, 80 tokenizáveis |
| [CodeDNA](https://huggingface.co/datasets/Helinity/python-security-benchmark) | exemplo de código | teste externo exploratório | 21 exemplos de CWEs do escopo |
| [CyberNative DPO v2](https://huggingface.co/datasets/CyberNative/Code_Vulnerability_Security_DPO_v2) | par vulnerável/corrigido | terceiro teste externo exploratório | 45 pares, 90 códigos |

O OWASP foi fixado no commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`;
PyVul em `d62d9fa7297a1e300675a597cf69e625ca242ee2`, CodeDNA em
`1340dfb3f083a964aff2a613de6bfe0f7514c3d1` e CyberNative em
`8034a7c4fee19311a1d5a8f1b1bf75191102c39b`. O código dessas bases foi
lido como **texto**, sem executar amostras. IDs, rótulos e CWEs não entram no
TF-IDF. A limpeza normaliza identificadores gerados e remove comentários e
docstrings conforme `training/supervised.py`.

O PyVul relevante tem 68/15/15 linhas brutas nos splits treino/validação/teste,
em 34 grupos de origem. **18** linhas de treino não puderam ser
tokenizadas pela rotina segura, restando **50/15/15** para o treino e as
avaliações de classificadores. Não misturamos grupos PyVul entre esses splits.
Dos 98 rótulos, 52 indicam vulnerabilidade e 46 são `SAFE`. Neste conjunto,
`SAFE` significa **corrigido para a CWE alvo**; não é atestado de que o arquivo
inteiro não tenha vulnerabilidades. Arquivo OWASP e trecho PyVul são unidades
diferentes, e várias linhas PyVul podem vir da mesma correção.

As tabelas abaixo usam F1 da classe vulnerável. **TP/FN/FP/TN** significam,
respectivamente, vulneráveis detectados, vulneráveis perdidos, controles
alertados e controles não alertados. F1 alto isolado não basta: é preciso olhar
FP e FN. Os testes externos já tinham sido examinados antes da busca de novas
famílias de modelo; por isso as comparações posteriores são **exploratórias e
pós-hoc**, mesmo quando cada configuração foi escolhida apenas por validação.

## 1. Primeiro treinamento do MLP: apenas OWASP

`training/supervised_mlp.py` repetiu os **mesmos quatro folds agrupados** do
experimento linear, conferindo o hash do manifesto de folds. Para cada fold,
testou texto bruto e texto normalizado; ajustou o TF-IDF somente no treino;
comparou três valores de regularização `alpha` (0,0001; 0,01; 1); selecionou
por **macro-F1 na validação**; reajustou em treino + validação e avaliou o
teste separado. Arquitetura: `MLPClassifier` com uma camada oculta de
**64 neurônios**, Adam, até **200 iterações** e TF-IDF de tokens/bigramas com
até 50.000 atributos. Repetiu o processo com sementes **42, 43 e 44**.

| Texto / modelo | Precisão média | Recall médio | F1 médio | FP médios | FN médios |
|---|---:|---:|---:|---:|---:|
| Bruto, MLP | 0,846 | 0,683 | **0,756** | 20,0 | 51,0 |
| Normalizado, MLP | 0,891 | 0,932 | **0,911** | 18,3 | 11,0 |
| Normalizado, LinearSVC de referência | 0,870 | 0,957 | **0,911** | 23 | 7 |

Cada linha MLP agrega predições externas aos folds para os 454 arquivos e,
depois, tira a média entre sementes; o desvio padrão do F1 normalizado foi
**0,0054**. F1 normalizado por semente: **0,918 / 0,906 / 0,909**. O MLP
reduziu FP, mas aumentou FN em relação ao LinearSVC. **22 dos 24 ajustes
finais** (4 folds × 2 representações × 3 sementes) alcançaram o limite de
iterações sem convergência formal. Este MLP entrou na comparação depois de
conhecidos os resultados lineares; não foi implantado. O registro completo,
com escolhas por fold e predições, está em `artifacts/supervised/mlp.json`.
Ele foi produzido com Python 3.11.18 e scikit-learn 1.9.1.

## 2. PyVul antes de entrar no treino

`training/pyvul_probe.py` aplicou o LinearSVC OWASP **congelado**, sem usar
rótulos PyVul para treino ou seleção. Dos 98 trechos, 80 passaram pela
tokenização e 18 ficaram incompatíveis (11 vulneráveis e 7 `SAFE`). Nos 80:

| Condição | TP | FN | FP | TN | F1 |
|---|---:|---:|---:|---:|---:|
| LinearSVC OWASP, PyVul tokenizável | 15 | 26 | 13 | 26 | **0,435** |

O resultado mostra transferência fraca para a unidade e o estilo do PyVul.
Também foi medida a API híbrida nos 98 trechos: ela tomou decisão em apenas
13 (7 TP, 5 FP, 1 TN); outros 67 ficaram inconclusivos e 18 incompatíveis.
Seu F1 **0,737 entre apenas 13 decisões** não representa desempenho nos 98.
O registro de predições e grupos está em `artifacts/supervised/pyvul_probe.json`.

## 3. Primeiros retreinos LinearSVC com PyVul

`training/mixed_probe.py` comparou TF-IDF de **palavras** e de **caracteres**,
com `LinearSVC(C=1, class_weight='balanced')`. Cada representação foi treinada
em **401 OWASP** (treino + validação) ou nesses 401 mais **50 PyVul de treino**.
Foi uma sondagem de quatro variantes, sem seleção independente, aplicada ao
teste local OWASP, à validação/teste PyVul e ao CodeDNA.

| Representação / treino | F1 OWASP teste (53) | F1 PyVul validação (15) | F1 PyVul teste (15) | F1 CodeDNA (21) | FP PyVul teste / CodeDNA |
|---|---:|---:|---:|---:|---:|
| Palavras, OWASP | 0,974 | 0,500 | 0,000 | 0,000 | 0 / 0 |
| Caracteres, OWASP | 0,927 | 0,429 | 0,333 | 0,000 | 2 / 1 |
| Palavras, OWASP + PyVul | 0,950 | 0,737 | **0,600** | 0,471 | 6 / 4 |
| Caracteres, OWASP + PyVul | 0,950 | 0,762 | 0,526 | **0,583** | 6 / 8 |

O acréscimo de PyVul trouxe recall externo, com perda de especificidade.
No teste PyVul, ambos os modelos mistos sinalizaram **6 de 7** `SAFE`; no
CodeDNA, o de caracteres sinalizou **8 de 12** controles. Os números completos,
inclusive matrizes de confusão, estão em `artifacts/supervised/mixed_probe.json`.

## 4. Busca pequena de peso e limiar

`training/weighted_probe.py` ampliou a busca para **12 combinações**:
TF-IDF palavras/caracteres × peso de cada exemplo PyVul {0,5; 1; 2} × limiar
da margem SVC {0; 0,2}. O ajuste inicial usou **338 OWASP + 50 PyVul**.
A escolha maximizou o **menor macro-F1** entre validações OWASP (63) e PyVul
(15), com desempate pela soma dos macro-F1 e menor peso PyVul. A escolhida
foi **caracteres, peso PyVul 1, limiar 0**. Seu F1 de validação da classe
vulnerável foi **0,905 OWASP** e **0,800 PyVul**. Depois foi reajustada em
**401 OWASP + 65 PyVul** (treino + validação das duas fontes).

| Teste da escolhida | TP | FN | FP | TN | F1 |
|---|---:|---:|---:|---:|---:|
| OWASP, 53 arquivos | 19 | 1 | 1 | 32 | **0,950** |
| PyVul, 15 trechos | 5 | 3 | 5 | 2 | **0,556** |
| CodeDNA, 21 exemplos | 7 | 2 | 7 | 5 | **0,609** |

A seleção favoreceu a validação PyVul, mas o teste PyVul ficou abaixo dela.
`training/frozen_candidate_probe.py` reaplicou **essa configuração já fixada**
ao CyberNative: **41 TP, 4 FN, 25 FP, 20 TN; F1 0,739** em 90 códigos.
É melhor em recall externo que o LinearSVC original, mas os 25 alertas em
códigos corrigidos impedem recomendar implantação. Resultados em
`artifacts/supervised/weighted_probe.json` e
`artifacts/supervised/frozen_candidate_probe.json`.

## 5. MLP retreinado com OWASP + PyVul e outras famílias

`training/alternative_models.py` testou duas configurações fixas por família:
MLP (32 neurônios/`alpha=0,01` ou 64/`alpha=1`), SVM RBF (`C=1` ou 3), SGD
logístico com elastic net (`alpha=0,0001` ou 0,001) e ComplementNB
(`alpha=0,1` ou 1). Todos usam TF-IDF de tokens/bigramas do código
normalizado; o MLP limita o vocabulário a **3.000** atributos e os outros a
**50.000**, portanto a comparação inclui essa diferença de representação.
O MLP usa até **160 iterações**, semente 42.

O treino de seleção continha **338 OWASP + 50 PyVul**. Em cada família,
escolheu-se a configuração pelo menor **macro-F1** nas validações OWASP (63)
e PyVul (15), com a média como desempate. Cada escolhida foi reajustada em
**401 OWASP + 65 PyVul** e testada nas quatro fontes. Os testes não entraram
na escolha das duas configurações **dentro** de cada família; a decisão de
experimentar essas famílias ocorreu depois da inspeção das fontes externas.

| Família / configuração escolhida | F1 treino | F1 validação OWASP / PyVul | F1 teste OWASP | F1 teste PyVul | F1 CodeDNA | F1 CyberNative |
|---|---:|---:|---:|---:|---:|---:|
| MLP, 32 neurônios, `alpha=0,01` | **0,990** | **0,625 / 0,667** | 0,889 | 0,625 | 0,737 | 0,750 |
| SVM RBF, `C=3` | 0,966 | 0,927 / 0,727 | 0,952 | 0,727 | 0,727 | 0,726 |
| SGD elastic net, `alpha=0,0001` | 0,973 | 0,878 / 0,737 | 0,857 | 0,500 | 0,625 | 0,846 |
| ComplementNB, `alpha=0,1` | 0,683 | 0,438 / 0,696 | 0,370 | 0,696 | 0,621 | 0,667 |

Os F1 de treino e validação acima são do **ajuste inicial**, antes do reajuste
com treino + validação. As matrizes de confusão seguintes são dos **testes após
o reajuste**, na ordem TP/FN/FP/TN:

| Modelo | OWASP | PyVul | CodeDNA | CyberNative |
|---|---|---|---|---|
| MLP | 16/4/0/33 | 5/3/3/4 | 7/2/3/9 | 36/9/15/30 |
| SVM RBF | 20/0/2/31 | 8/0/6/1 | 8/1/5/7 | 45/0/34/11 |
| SGD elastic net | 15/5/0/33 | 4/4/4/3 | 5/4/2/10 | 44/1/15/30 |
| ComplementNB | 5/15/2/31 | 8/0/7/0 | 9/0/11/1 | 45/0/45/0 |

O **MLP misto mostra forte lacuna treino/validação** e não convergiu
formalmente no limite de 160 iterações. O SVM RBF detectou todos os positivos
no PyVul e CyberNative, mas alertou **6 de 7** e **34 de 45** negativos nessas
fontes. O SGD foi melhor no CyberNative, porém perdeu 4 dos 8 positivos
PyVul e 4 dos 9 CodeDNA. O ComplementNB marcou todos os 90 códigos
CyberNative como vulneráveis. Nenhum modelo equilibrou esses erros em todas
as fontes. Modelos reajustados e predições estão em
`artifacts/supervised/alternatives/` e
`artifacts/supervised/alternative_models.json`. Este segundo experimento foi
executado com Python 3.14.7 e scikit-learn 1.9.1.

### Sensibilidade do MLP misto à inicialização

`training/mlp_seed_stability.py` repetiu a configuração escolhida com sementes
42, 43 e 44, mantendo **inclusive a ordem das linhas** do reajuste original.
Assim, a semente 42 reproduz exatamente as métricas do MLP em
`alternative_models.json`. Os F1 de teste foram:

| Semente | OWASP | PyVul | CodeDNA | CyberNative | FP CyberNative |
|---|---:|---:|---:|---:|---:|
| 42 | 0,889 | 0,625 | 0,737 | 0,750 | 15 |
| 43 | 0,919 | 0,588 | 0,737 | 0,766 | 13 |
| 44 | 0,947 | 0,588 | 0,667 | 0,750 | 15 |

Essa repetição mede apenas três inicializações; não é intervalo de confiança
nem substitui teste em projetos novos. O registro está em
`artifacts/supervised/mlp_seed_stability.json`.

## Interpretação e decisão

O primeiro MLP **não superou** o LinearSVC no F1 local do OWASP. Seu F1 alto
nos folds não demonstra generalização externa: os arquivos OWASP compartilham
estilo e famílias. O MLP retreinado com PyVul apresenta uma lacuna concreta
entre treino e validação, compatível com **overfitting clássico**. Além disso,
as diferenças de desempenho entre OWASP, PyVul, CodeDNA e CyberNative indicam
dependência de domínio; diferenças de unidade, rótulo e contexto também
contribuem. Não é possível atribuir toda a queda externa apenas a overfitting.

**Não trocamos o modelo servido**. A API usa o LinearSVC original no domínio
semelhante ao treino; fora dele, a política híbrida usa indícios AST ou retorna
inconclusivo. Os modelos mistos fazem decisão binária em todos os exemplos
tokenizáveis e ainda têm muitos FP ou FN externos. Como as fontes externas já
foram inspecionadas, uma comparação definitiva exigiria novos projetos
inteiros reservados antes de escolher arquitetura, representação e limiar.
Para a disciplina de IA, estes experimentos documentam uma tentativa real de
melhoria, seus ganhos parciais e os limites mensuráveis de generalização.

## Reprodução e arquivos

Com as dependências Python instaladas e os clones das fontes externas nos
caminhos `datasets/raw/` indicados pelos scripts (diretório ignorado pelo Git),
os clones podem ser obtidos e fixados assim, partindo da raiz do projeto:

```bash
mkdir -p datasets/raw
git clone https://github.com/hongthanh909/Dataset_PyVul.git datasets/raw/Dataset_PyVul
git -C datasets/raw/Dataset_PyVul checkout d62d9fa7297a1e300675a597cf69e625ca242ee2
git clone https://huggingface.co/datasets/Helinity/python-security-benchmark datasets/raw/CodeDNA
git -C datasets/raw/CodeDNA checkout 1340dfb3f083a964aff2a613de6bfe0f7514c3d1
git clone https://huggingface.co/datasets/CyberNative/Code_Vulnerability_Security_DPO_v2 datasets/raw/CyberNativeDPOv2
git -C datasets/raw/CyberNativeDPOv2 checkout 8034a7c4fee19311a1d5a8f1b1bf75191102c39b
```

Com os arquivos OWASP processados e os clones externos disponíveis, execute:

```bash
.venv/bin/python training/supervised_mlp.py --seeds 42 43 44
.venv/bin/python training/pyvul_probe.py
.venv/bin/python training/mixed_probe.py
.venv/bin/python training/weighted_probe.py
.venv/bin/python training/frozen_candidate_probe.py
.venv/bin/python training/alternative_models.py
.venv/bin/python training/mlp_seed_stability.py
```

`supervised_mlp.py` depende de `artifacts/supervised/evaluation.json` e do
manifesto de folds já preparados. Os scripts posteriores dependem dos splits
OWASP processados e dos commits externos fixados. A reprodução **exata**
depende das versões de Python/scikit-learn registradas em cada JSON; treinar
em outra versão pode produzir diferenças. Os experimentos salvos, inclusive
predições por exemplo, são a evidência primária dos números deste documento.
Nenhum comando acima instala automaticamente um modelo novo na API.

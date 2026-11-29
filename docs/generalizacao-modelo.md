# Generalização e overfitting do classificador SecureCode RL

Data da análise: 28 de novembro de 2026. Escopo: classificação binária de código
Python para as CWEs 89, 78, 94, 614 e 330. Este documento trata do classificador
supervisionado; a política Q-Learning para correção é uma tarefa diferente.
O histórico completo dos MLPs e dos retreinos com PyVul está em
[treinamentos-mlp-pyvul.md](treinamentos-mlp-pyvul.md).

## Resposta curta

O LinearSVC original **não mostra um overfitting clássico acentuado dentro do
OWASP Benchmark**: F1 médio da classe vulnerável de 0,930 no treino, 0,903 na
validação e 0,909 no teste agrupado da sondagem com configuração fixa. Entretanto,
ele **não generaliza bem para as fontes externas examinadas**. No CodeDNA,
previu negativo para todos os 21 casos do escopo, incluindo 9 vulneráveis. No
PyVul, acertou poucos positivos e falhou em muitos outros; parte dos trechos nem
pôde ser tokenizada. A interpretação mais forte é dependência do estilo e das
famílias do benchmark, somada a diferença de unidade entre arquivos e trechos.

Uma terceira fonte externa avaliada depois dos experimentos anteriores,
CyberNative DPO v2, confirmou a falha do LinearSVC: ele marcou como negativos
os 90 códigos de 45 pares vulnerável/corrigido de CWE-78 e CWE-89.

Isso é uma forma prática de sobreajuste **ao domínio do corpus**, mesmo sem uma
lacuna grande entre treino e validação local. Não é possível provar ausência de
overfitting a partir de um número finito de datasets. A versão atual da API
combina LinearSVC com triagem por similaridade e regras AST; ela sinaliza padrões
externos conhecidos, mas sua cobertura em trechos reais ainda é baixa. Portanto,
**não há evidência para chamá-la de detector geral confiável**.

No retreino exploratório com OWASP + PyVul, MLP, SVM RBF, SGD elastic net e
ComplementNB não deram ganho consistente nas quatro fontes. O MLP teve forte
lacuna entre treino e validação; o SVM RBF recuperou mais vulnerabilidades,
mas elevou muito os falsos positivos. Seus pesos foram guardados como
candidatos e não alteram a API.

## Como medimos

| Fonte | Unidade | Uso nesta análise | Limite principal |
|---|---|---|---|
| [OWASP Benchmark Python 0.1](https://github.com/OWASP-Benchmark/BenchmarkPython) | arquivo gerado | 454 arquivos, 4 folds separados por grupo de fluxo | famílias muito semelhantes dentro da mesma fonte |
| [CodeDNA v0.1.0](https://huggingface.co/datasets/Helinity/python-security-benchmark) | exemplo, às vezes com dois arquivos | 21 casos de CWE compatível entre 115 elegíveis | sintético, pequeno, rótulos sem revisão humana independente |
| [Dataset_PyVul v2](https://github.com/hongthanh909/Dataset_PyVul) | trecho de função antes/depois de correção | 98 linhas CWE-78/89, 34 grupos de origem | `SAFE` significa corrigido para a CWE alvo; alguns trechos incompletos e pares/chunks correlacionados |
| [CyberNative DPO v2](https://huggingface.co/datasets/CyberNative/Code_Vulnerability_Security_DPO_v2) | par de função vulnerável/corrigida | 45 pares Python, 90 códigos, CWE-78/89 | sintético, apenas quatro famílias de forma; verificação dos autores não reproduzida aqui |

O OWASP está fixado no commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`.
CodeDNA foi lido no commit `1340dfb3f083a964aff2a613de6bfe0f7514c3d1`
e PyVul no commit `d62d9fa7297a1e300675a597cf69e625ca242ee2`.
CyberNative foi fixado no commit `8034a7c4fee19311a1d5a8f1b1bf75191102c39b`.
Nenhum arquivo dessas bases foi executado. A normalização do código remove
comentários e identificadores gerados conforme `training/supervised.py`; IDs,
CWE e rótulos não entram no TF-IDF. Foram conferidos hashes de conteúdo
normalizado; não houve duplicata exata dos exemplos externos no treino OWASP.

## Evidências

### Dentro do OWASP

A sondagem de configuração fixa (`training/overfitting_probe.py`) usa os mesmos
folds agrupados do experimento original. O LinearSVC `C=1`, peso balanceado,
teve F1 médio 0,930/0,903/0,909 em treino/validação/teste. O F1 agregado das
predições externas aos folds foi 0,911 (28 FP, 3 FN). A configuração com
regularização mais forte (`C=0,1`) caiu para F1 0,838 agregado; ComplementNB,
para 0,741. O experimento original, que escolhia `C` por fold, registrou F1
agregado 0,911 com 23 FP e 7 FN. Essas diferenças de protocolo impedem usar
os números como uma ordenação independente de modelos.

Para o modelo demonstrativo treinado em 401 exemplos OWASP, o teste local de
53 arquivos teve F1 0,974 (19 TP, 1 FN, 33 TN). A similaridade cosseno média
de cada arquivo desse teste ao vizinho mais próximo do treino foi 0,827; o
menor valor foi 0,661. Grupos de fluxo separados continuam podendo ter texto
parecido. Essa medida **não comprova vazamento**, mas mostra que um teste na
mesma fonte exige cautela ao inferir desempenho em outros projetos.

### Transferência sem retreino

| Fonte/condição | Suporte avaliado | TP | FN | FP | TN | F1 vulnerável |
|---|---:|---:|---:|---:|---:|---:|
| CodeDNA, LinearSVC congelado | 21 | 0 | 9 | 0 | 12 | 0,000 |
| CodeDNA, regra AST refinada após inspeção | 21 | 8 | 1 | 0 | 12 | 0,941 |
| PyVul, LinearSVC congelado | 80 tokenizáveis | 15 | 26 | 13 | 26 | 0,435 |
| PyVul, regra AST | 98 | 7 | 45 | 5 | 41 | 0,219 |

No CodeDNA, o TF-IDF reconheceu em média 44,9 atributos por exemplo relevante,
contra 265,7 nos arquivos de teste locais. A similaridade média ao treino foi
0,325. O modelo previu todos os 21 como negativos, sem margem exatamente no
limiar. No PyVul, 18 dos 98 trechos têm tokenização incompatível com a política
segura do modelo (11 vulneráveis e 7 `SAFE`); eles não foram silenciosamente
descartados do relatório. As 98 linhas representam 34 grupos, não 98 falhas
independentes.

A regra AST foi refinada **depois** da inspeção CodeDNA, para reconhecer SQL
dinâmico mesmo quando outro valor é parametrizado e para não sinalizar
identificadores escolhidos de mapas constantes ou enumerações. Seu resultado no
CodeDNA é pós-hoc e não é uma nova validação independente. No OWASP, a regra
refinada tem 161 TP, 0 FN, 40 FP e 253 TN.

### Estado da versão híbrida servida

A API mantém o LinearSVC congelado para código com similaridade cosseno de pelo
menos 0,5 a seus 401 vetores de treino. Abaixo disso, um alerta AST produz
“possível vulnerabilidade”; sem alerta, a resposta é **inconclusiva**, não
“segura”. O limiar 0,5 foi escolhido após ver o CodeDNA e ainda precisa de
validação independente. O artefato `reference.joblib` e seu hash em `model.json`
permitem reproduzir a triagem. O modelo estatístico original não recebeu dados
externos no treino.

No CodeDNA, essa política sinalizou 8 vulneráveis e se absteve nos 13 outros
casos (1 vulnerável e 12 seguros). No PyVul, decidiu apenas 13 dos 98 trechos:
7 TP, 5 FP, 1 TN. Os outros 67 ficaram inconclusivos e 18 foram incompatíveis
com a tokenização. O F1 de 0,737 entre as **13 decisões** não descreve os 98
casos; a cobertura decisiva é só 13,3%. O resultado evidencia que a política é
mais honesta sobre padrões desconhecidos, mas ainda não resolve a cobertura
requerida para um detector geral.

### Tentativas de ampliar o treino

Uma sondagem posterior (`training/mixed_probe.py`) acrescentou os 50 trechos
PyVul de treino que passaram pela tokenização aos 401 exemplos OWASP. Os grupos
PyVul de treino e teste não se cruzam. Com `C=1` fixo:

| TF-IDF + LinearSVC | OWASP teste, F1 | PyVul validação, F1 | PyVul teste, F1 | CodeDNA, F1 |
|---|---:|---:|---:|---:|
| palavras, OWASP apenas | 0,974 | 0,500 | 0,000 | 0,000 |
| caracteres, OWASP apenas | 0,927 | 0,429 | 0,333 | 0,000 |
| palavras, OWASP + PyVul treino | 0,950 | 0,737 | 0,600 | 0,471 |
| caracteres, OWASP + PyVul treino | 0,950 | 0,762 | 0,526 | 0,583 |

O treino misto aumentou recall fora do OWASP, mas trouxe muitos alarmes:
no teste PyVul de 15 trechos, a variante de palavras teve 6 FP entre 7 casos
`SAFE`; no CodeDNA teve 4 FP entre 12 seguros. A variante de caracteres teve
8 FP entre 12 seguros no CodeDNA. Todos esses conjuntos já haviam sido
inspecionados antes da sondagem; os números servem para formular hipóteses,
**não para escolher a próxima versão de produção**. Nenhum desses pesos foi
implantado.

### Triagem de uma terceira fonte

Inspecionei o [dataset acadêmico de funções Python no Zenodo](https://zenodo.org/records/13870382),
versão 2.0, arquivo `data_Python.csv` (MD5 publicado
`bfcfe46b96638d1e9c5e8bacaf6a64ef`). Há 177 pares `vul_code`/`patch`
nas CWEs 78, 89, 94 e 330, oriundos de 39 URLs de repositório; não há
CWE-614 nesse recorte. Todos os 177 campos de código vulnerável e os 177
campos de patch estão sem quebras de linha no CSV. Isso colapsa a estrutura
de muitos blocos Python e impede uma comparação AST equivalente à entrada
da aplicação. Os patches são rótulos de correção de função, não prova de que
um arquivo inteiro está seguro. Por isso não usei essa fonte para selecionar
modelo nem para alegar confirmação externa. O CSV local fica ignorado pelo Git.

### Busca pequena com peso de domínio

Executei também `training/weighted_probe.py`: TF-IDF de palavras ou caracteres,
peso dos trechos PyVul em {0,5; 1; 2} e limiar da margem SVC em {0; 0,2}.
Foram 12 combinações. Treino: 338 arquivos OWASP e 50 trechos PyVul
tokenizáveis. A escolha maximizou o menor macro-F1 entre as validações OWASP
(63 arquivos) e PyVul (15 trechos), sem consultar os testes durante a escolha;
depois houve reajuste em treino + validação de ambas as fontes. A escolhida foi
TF-IDF de caracteres, peso externo 1 e limiar 0.

| Teste da variante escolhida | TP | FN | FP | TN | F1 vulnerável |
|---|---:|---:|---:|---:|---:|
| OWASP, 53 arquivos | 19 | 1 | 1 | 32 | 0,950 |
| PyVul, 15 trechos | 5 | 3 | 5 | 2 | 0,556 |
| CodeDNA, 21 exemplos | 7 | 2 | 7 | 5 | 0,609 |

O resultado melhora recall em relação ao LinearSVC original fora do OWASP,
mas perde especificidade: no teste PyVul, 5 de 7 controles `SAFE` foram
sinalizados. A validação PyVul tinha apenas 15 trechos; uma busca de 12
combinações pode se ajustar a ela. Além disso, as duas fontes externas já
haviam sido inspecionadas antes deste experimento. Registrei todos os candidatos
em `artifacts/supervised/weighted_probe.json` e **não substituí o modelo servido**.

### Sequência de testes da configuração atual

O script `training/current_suite.py` recompõe, nesta ordem, as avaliações do
CodeDNA, PyVul e CyberNative com os commits fixados; mede o modelo demonstrativo
no teste local OWASP; e acrescenta um comentário irrelevante a cada entrada para
verificar estabilidade de `status` e classe. Registra a versão e os hashes dos
pesos e dos vetores de referência. Código das bases é tratado somente como texto.

| Condição | Total | Resultado da configuração híbrida |
|---|---:|---|
| OWASP, teste local | 53 | 19 TP, 1 FN, 0 FP, 33 TN; F1 0,974; 100% decididos |
| CodeDNA, CWE do escopo | 21 | 8 vulneráveis alertados, 1 vulnerável inconclusivo, 12 seguros inconclusivos; 38,1% decididos |
| PyVul, CWE-78/89 | 98 | 7 TP, 5 FP, 1 TN entre 13 decisões; 67 inconclusivos e 18 incompatíveis; 13,3% decididos |
| CyberNative, CWE-78/89 | 90 (45 pares) | 45 vulneráveis alertados; 17 corrigidos alertados e 28 corrigidos inconclusivos; 68,9% decididos |

No CyberNative, o LinearSVC original isolado produziu 45 FN e 45 TN: previu
negativo para todos. A regra AST teve os mesmos 45 TP e 17 FP do caminho
externo da versão híbrida. Em **28 de 45 pares**, a versão vulnerável recebeu
alerta e a corrigida não recebeu; esta última ficou inconclusiva, não foi
declarada segura. Não houve duplicata exata normalizada com o treino OWASP.
As 45 duplas não são 45 projetos independentes: a fonte contém poucas famílias
de código, e seus próprios autores a descrevem como prévia de avaliação.

O teste de estabilidade acrescentou apenas um comentário sem efeito a 262
entradas (53 OWASP, 21 CodeDNA, 98 PyVul, 90 CyberNative). Os 262 resultados
mantiveram `status` e classe. Isso verifica uma invariância simples, não
garante robustez a refatorações ou APIs novas.

### Retreino candidato submetido à terceira fonte

A variante de caracteres e treino misto já selecionada nas validações OWASP +
PyVul foi reajustada com os mesmos 401 arquivos OWASP e 65 trechos PyVul
tokenizáveis de treino + validação, sem mudar peso nem limiar, e então aplicada
ao CyberNative. Resultado: **41 TP, 4 FN, 25 FP, 20 TN**, F1 vulnerável 0,739.
Detecta mais que o LinearSVC original nessa fonte, porém é inferior à regra
AST em precisão e F1 e ainda gera muitos alertas nos códigos corrigidos.
O teste CyberNative só era novo até a primeira avaliação; novas alterações
guiadas por seus resultados seriam pós-hoc. **Nenhum peso novo foi implantado.**

### Retreino de MLP e outras famílias

`training/alternative_models.py` comparou MLP (uma camada oculta), SVM com
kernel RBF, classificador linear SGD com regularização elastic net e
ComplementNB. Todas as famílias receberam TF-IDF de tokens e bigramas do
código normalizado; o MLP limitou o vocabulário a 3.000 atributos para manter
o treino pequeno, e as demais famílias a 50.000. Assim, a comparação inclui
essa diferença de representação. Cada família teve duas configurações fixas.
O treino de seleção reuniu 338 arquivos OWASP e 50 trechos PyVul. Escolhi a
configuração pelo **menor macro-F1 entre as validações OWASP (63) e PyVul (15)**,
com média como desempate. Reajustei cada configuração escolhida com treino e
validação (401 OWASP e 65 PyVul). O teste ficou separado desse ajuste.

| Modelo escolhido | F1 treino de seleção | F1 validação OWASP / PyVul | F1 teste OWASP | F1 teste PyVul | F1 CodeDNA | F1 CyberNative |
|---|---:|---:|---:|---:|---:|---:|
| MLP, 32 neurônios, `alpha=0,01` | 0,990 | 0,625 / 0,667 | 0,889 | 0,625 | 0,737 | 0,750 |
| SVM RBF, `C=3` | 0,966 | 0,927 / 0,727 | 0,952 | 0,727 | 0,727 | 0,726 |
| SGD elastic net, `alpha=0,0001` | 0,973 | 0,878 / 0,737 | 0,857 | 0,500 | 0,625 | 0,846 |
| ComplementNB, `alpha=0,1` | 0,683 | 0,438 / 0,696 | 0,370 | 0,696 | 0,621 | 0,667 |

F1 é o da classe vulnerável. Todas essas variantes fazem decisão binária em
100% dos exemplos tokenizáveis; não têm a opção inconclusiva da versão híbrida.
As matrizes de confusão tornam visíveis os erros que o F1 esconde:

| Modelo | OWASP (TP/FN/FP/TN) | PyVul (TP/FN/FP/TN) | CodeDNA (TP/FN/FP/TN) | CyberNative (TP/FN/FP/TN) |
|---|---|---|---|---|
| MLP | 16/4/0/33 | 5/3/3/4 | 7/2/3/9 | 36/9/15/30 |
| SVM RBF | 20/0/2/31 | 8/0/6/1 | 8/1/5/7 | 45/0/34/11 |
| SGD elastic net | 15/5/0/33 | 4/4/4/3 | 5/4/2/10 | 44/1/15/30 |
| ComplementNB | 5/15/2/31 | 8/0/7/0 | 9/0/11/1 | 45/0/45/0 |

O **MLP apresenta sobreajuste clássico no ajuste de seleção**: F1 0,990 no
treino, mas 0,625 e 0,667 nas duas validações, além de aviso de que chegou
ao limite de 160 iterações sem convergência formal. Após o reajuste, repetimos
a mesma configuração com sementes 42, 43 e 44 (`training/mlp_seed_stability.py`).
O F1 de teste variou de 0,889 a 0,947 no OWASP, 0,588 a 0,625 no PyVul,
0,667 a 0,737 no CodeDNA e 0,750 a 0,766 no CyberNative. No CyberNative, os
falsos positivos variaram de 13 a 15. São só três inicializações, portanto
uma checagem limitada de estabilidade, não um intervalo de confiança.

O SVM RBF recuperou todos os positivos PyVul e CyberNative, mas sinalizou
respectivamente 6 de 7 e 34 de 45 negativos. O SGD teve F1 alto no
CyberNative, porém perdeu 4 de 8 positivos PyVul e 4 de 9 no CodeDNA. O
ComplementNB marcou todos os pares CyberNative como vulneráveis. Nenhuma das
famílias demonstrou equilíbrio consistente nas quatro fontes.

As fontes externas já haviam sido examinadas antes da escolha destas famílias,
então **esta comparação é exploratória e pós-hoc**, mesmo com seleção das
configurações feita somente nas validações. OWASP e trechos PyVul também usam
unidades de classificação diferentes; `SAFE` em PyVul significa corrigido
para a CWE alvo. Não usei os testes externos para escolher pesos ou limiares,
nem substituí o modelo servido. Os quatro modelos reajustados estão em
`artifacts/supervised/alternatives/` como candidatos reproduzíveis, não como
nova versão aprovada do detector.

## Alternativas consideradas e decisão

| Alternativa | Evidência atual | Decisão |
|---|---|---|
| Regularização mais forte e ComplementNB | F1 externo aos folds OWASP inferior ao LinearSVC; novo ComplementNB teve muitos FP externos | Não integrar |
| MLP de 64 neurônios, apenas OWASP | F1 médio praticamente empatado no OWASP; 22/24 ajustes finais sem convergência formal | Não integrar |
| MLP de 32 neurônios, OWASP + PyVul | Melhora parte dos testes externos, mas há grande lacuna treino/validação e não convergiu formalmente | Manter candidato experimental |
| SVM RBF e SGD elastic net, OWASP + PyVul | Recall ou F1 bons em fontes específicas, com FP ou FN altos em outras | Manter candidatos experimentais |
| TF-IDF de caracteres sem novos dados | Não resolveu CodeDNA e piorou o teste OWASP | Não integrar |
| Treino misto OWASP + PyVul | Mais recall externo, muitos FP e poucos grupos de avaliação | Manter como experimento |
| Regra AST + abstenção fora do domínio | Evita negativos enganosos; cobertura baixa em PyVul | Manter como triagem experimental |

Para uma entrega de disciplina, o caminho atual demonstra uma decisão de IA
reproduzível, comparação com baselines, mudança de domínio e resposta
inconclusiva quando falta evidência. O próximo avanço prático é aumentar a
curadoria de código Python rotulado por projeto, e só então repetir a busca
pequena em um teste novo que permaneça intocado.

Uma sequência viável para a próxima rodada é:

1. **Dados (prioridade alta):** curar pares antes/depois de funções completas
   para CWE-78 e CWE-89, preservar repositório e commit, verificar manualmente
   uma amostra dos rótulos e montar um novo teste por projeto. Acrescentar
   CWE-94/614/330 apenas quando houver negativos comparáveis. Não converter
   toda correção em “arquivo seguro”.
2. **Representação (prioridade média):** comparar tokens de código com n-gramas
   de caracteres e um pequeno vetor de sinais AST. Ajustar pesos e limiar só
   na validação por projeto, com limite explícito de falsos positivos.
3. **Abstenção (prioridade média):** calibrar a similaridade mínima e a margem
   necessária para emitir uma decisão, medindo cobertura e erros juntos.
   Regras podem explicar alertas, mas não devem transformar ausência de alerta
   em garantia de segurança.

## Como comprovar ou refutar sobreajuste com mais força

1. Definir a unidade e o rótulo antes do treino: arquivo, função ou trecho;
   “corrigido para CWE-89” não equivale a “arquivo sem vulnerabilidades”.
2. Reservar **novos projetos inteiros** como teste intocado, com quantidade
   suficiente de positivos e negativos por CWE. Agrupar por repositório,
   commit e família de correção; manter pares antes/depois e chunks juntos.
3. Conferir duplicatas exatas e quase duplicatas entre treino e teste, inclusive
   após normalização. Registrar IDs, origem, licença, hashes e exclusões.
4. Selecionar fonte de treino, modelo, representação, limiar de abstenção e
   eventuais regras somente por validação interna. Congelar código e pesos;
   executar o teste externo uma vez e preservar predições por exemplo.
5. Relatar precision, recall, F1, FP/FN **e cobertura de decisões**, por CWE e
   por projeto. Intervalos de incerteza devem reamostrar projetos/grupos,
   não linhas correlacionadas. Repetir com outras fontes para testar mudança
   de domínio.

Se o treino for alto e a validação por projeto cair de modo consistente,
há evidência de sobreajuste. Se treino e validação por projeto forem ambos
baixos, há subajuste ou atributos inadequados. Se a validação dentro do
benchmark for alta e a externa cair, como aqui, há forte evidência de
dependência da distribuição do benchmark; também podem contribuir diferenças
de rótulo, unidade e contexto. Nenhum resultado isolado identifica uma única
causa nem prova capacidade de generalização universal. A estratégia de
[validação por grupos do scikit-learn](https://scikit-learn.org/stable/modules/cross_validation.html#cross-validation-iterators-for-grouped-data)
é a referência para impedir que grupos relacionados atravessem partições.

## Próxima decisão técnica

Manter a versão híbrida como **triagem experimental** e exibir as abstenções.
Antes de outro retreino implantável, curar mais exemplos Python com rótulos
compatíveis e licença de uso verificável; separar por projeto e conservar
um novo teste intocado. A [base VUDENC](https://arxiv.org/abs/2201.08441)
e o [dataset multilinguagem de funções do Zenodo](https://zenodo.org/records/13870382)
são candidatos para essa curadoria, mas seus rótulos por trecho/função e
correção precisam ser alinhados à tarefa por arquivo. A melhoria prioritária
não é trocar de arquitetura por si só: é obter dados e avaliação que
representem os padrões que a aplicação pretende receber.

## Artefatos e reprodução

- `artifacts/supervised/overfitting_probe.json`: métricas e predições por fold.
- `artifacts/supervised/external_probe.json`: CodeDNA, margens e similaridade.
- `artifacts/supervised/pyvul_probe.json`: PyVul, inclusive incompatíveis e abstenções.
- `artifacts/supervised/mixed_probe.json`: quatro variantes exploratórias.
- `artifacts/supervised/weighted_probe.json`: 12 combinações, escolha por validação e testes posteriores.
- `artifacts/supervised/cybernative_probe.json`: predições da nova fonte pareada.
- `artifacts/supervised/frozen_candidate_probe.json`: retreino candidato com seleção previamente fixa.
- `artifacts/supervised/current_suite.json`: métricas da sequência e teste de estabilidade.
- `artifacts/supervised/alternative_models.json`: grades, seleção, matrizes de confusão, predições e hashes dos quatro modelos reajustados.
- `artifacts/supervised/mlp_seed_stability.json`: repetições do MLP com três sementes.
- `artifacts/supervised/alternatives/`: modelos candidatos serializados; a API não os carrega.
- `artifacts/supervised/model.json` e `reference.joblib`: versão servida e referência de domínio.

Os scripts correspondentes estão em `training/`. Os clones externos ficam em
`datasets/raw/`, ignorado pelo Git. Na instalação atual com Python 3.14,
44 testes direcionados ao classificador, API e regras passaram. A suíte completa
teve 51 aprovações e 3 falhas de infraestrutura/protocolo legado: ausência
do clone OWASP no caminho padrão e contagens de transformações fixadas para o
parser Python 3.11. Essas falhas não foram tratadas como evidência favorável
à generalização.

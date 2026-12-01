# Resultados v2 — validação cruzada por grupos

Protocolo: `docs/expansion.md`. Resultados e código v1 preservados em `experiments/v1/`.
Corpus oficial: 454 casos, 26 grupos de fluxo, 4 folds.
Três sementes (42/43/44), 10.000 episódios por fold/semente, hiperparâmetros fixos.
Cada caso é avaliado uma vez fora do treino por semente. Nenhum grupo atravessa
treino, validação e teste da mesma rodada. A validação interna não inclui o teste.

## Cobertura real

| CWE | Casos | Positivos | Negativos | Transformáveis | Grupos transformáveis |
|---|---:|---:|---:|---:|---:|
| 89 | 16 | 5 | 11 | 5 | 4 |
| 78 | 20 | 13 | 7 | 20 | 8 |
| 94 | 53 | 20 | 33 | 24 | 11 |
| 614 | 39 | 24 | 15 | 22 | 13 |
| 330 | 326 | 99 | 227 | 18 | 9 |

Total de candidatos: 89, contra 5 na v1.
Certificados locais: parametrização SQL, atributo Secure de cookie e fonte de
aleatoriedade do SO para bytes. Cookies exigem HTTPS; nenhum certificado cobre
equivalência funcional do programa inteiro ou o protocolo completo de autenticação.

## Partições (total / tratáveis)

| Fold | Treino | Validação | Teste |
|---|---:|---:|---:|
| 1 | 262 / 24 | 96 / 12 | 96 / 9 |
| 2 | 217 / 20 | 141 / 13 | 96 / 12 |
| 3 | 192 / 21 | 121 / 11 | 141 / 13 |
| 4 | 237 / 25 | 96 / 9 | 121 / 11 |

## Agregação fora do treino

As métricas são calculadas concatenando trajetórias dos folds por semente, não
fazendo média simples de percentuais com denominadores diferentes.

| Política | Recompensa média ± DP entre sementes | Ações médias | Correções / positivos | Correções / tratáveis | Alterações indevidas |
|---|---:|---:|---:|---:|---:|
| q_learning | 0.278 ± 0.000 | 1.392 | 41.6% | 100.0% | 7.5% |
| random | -22.256 ± 0.265 | 4.079 | 3.5% | 8.5% | 2.8% |
| rule_based | 0.278 ± 0.000 | 1.392 | 41.6% | 100.0% | 7.5% |

## Resultado de cada semente

| Política | Semente | Correções validadas | Tratáveis | Positivos | Negativos | Ações em estados nunca visitados (Q) |
|---|---:|---:|---:|---:|---:|---:|
| random | 42 | 8 | 67 | 161 | 293 | N/A |
| rule_based | 42 | 67 | 67 | 161 | 293 | N/A |
| q_learning | 42 | 67 | 67 | 161 | 293 | 0 |
| random | 43 | 4 | 67 | 161 | 293 | N/A |
| rule_based | 43 | 67 | 67 | 161 | 293 | N/A |
| q_learning | 43 | 67 | 67 | 161 | 293 | 0 |
| random | 44 | 5 | 67 | 161 | 293 | N/A |
| rule_based | 44 | 67 | 67 | 161 | 293 | N/A |
| q_learning | 44 | 67 | 67 | 161 | 293 | 0 |

## Interpretação e limites

Estado v3: ações aplicáveis, último resultado, passos restantes e edição pendente
(2.240 estados, contra ~287 mil na v2). Com as ações limitadas às disponíveis, nenhum
fold tem ação em estado nunca visitado, e o Q-Learning empata com a política por regras
em correções, ações e recompensa: no OWASP cada arquivo pede no máximo uma correção.
Cinco transformações restritas (SQL, shlex.quote em comando via shell, eval →
ast.literal_eval, cookie Secure e SystemRandom) cobrem 67 dos 161 positivos. As
alterações indevidas (7,5%) são arquivos negativos com a mesma forma sintática dos
positivos (CWE-78/94): a política não vê fluxo de dados e endurece esses trechos também.
Ordem e generalização são avaliadas em `training/repair_priority.py` e
`training/multi_repair.py`.

O corpus foi inspecionado e já houve avaliação v1: esta é uma avaliação exploratória,
não confirmação independente. Reparticionar dados conhecidos não os torna novos.
Grupos são heurísticos e templates de sinks continuam compartilhados entre partições.
Desvio entre sementes não é intervalo de confiança: os folds compartilham treinos.
161 positivos oficiais incluem 94 sem transformação suportada (exec, fluxos não restritos); negativos: 293.
Regressão funcional e sucesso completo são desconhecidos (null), não zero.

## Detecção AST no corpus selecionado (separada da política)

| CWE | TP | FP | TN | FN | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 89 | 5 | 0 | 11 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 |
| 78 | 13 | 7 | 0 | 0 | 0.650 | 1.000 | 0.788 | 1.000 | 0.000 |
| 94 | 19 | 30 | 3 | 1 | 0.388 | 0.950 | 0.551 | 0.909 | 0.050 |
| 614 | 22 | 0 | 15 | 2 | 1.000 | 0.917 | 0.957 | 0.000 | 0.083 |
| 330 | 92 | 0 | 227 | 7 | 1.000 | 0.929 | 0.963 | 0.000 | 0.071 |

## Artefatos

- `datasets/manifests/folds.json`: todos os IDs, grupos e distribuições de cada partição.
- `artifacts/metrics/cross_validation.json`: trajetórias por fold, semente e política.
- `artifacts/metrics/cross_validation.csv`: resultados agregados por semente.
- `artifacts/cross_validation/`: checkpoints, IDs de treino e históricos dos 12 treinamentos.
- `artifacts/metrics/test.json`: holdout secundário do modelo demonstrativo, separado da CV.
- `artifacts/plots/cv_*.png`: gráficos da avaliação cruzada.

Os checkpoints da aplicação são escolhidos somente pela validação do modelo
demonstrativo, nunca pela recompensa dos folds externos.

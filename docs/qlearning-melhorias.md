# Melhorias do Q-Learning (estado v3)

Data: 1º de dezembro de 2026. Branch `fix-classificador`. Python 3.11.

## Resumo

| # | Mudança | Antes | Depois |
|---|---|---|---|
| 1 | Estado relativo na priorização | 16/24 nos pares inéditos | **24/24** (3 sementes) |
| 2 | Estado do ambiente principal reduzido | 286.720 estados; 210 ações em estados nunca vistos | **2.240** estados; **0** |
| 3 | Arquivos com várias vulnerabilidades | não avaliado | **30/30** com 2 e com 3 correções |
| 4 | Exploração | ε mínimo no episódio ~600 (×0,995) | ~6.000 (×0,9995) |
| 5 | Correções para CWE-78 e CWE-94 | 45 vulneráveis corrigíveis | **67** |
| 6 | Q-Learning com aproximação linear | — | **24/24** nos pares inéditos |

Os 82 testes de `backend/tests` passam.

## 1. Estado relativo na priorização (`training/repair_priority.py`)

Com o estado em contagens absolutas (cookies, random, pendentes, passos), os
pares (1,3) e (3,1) correspondem a linhas da tabela nunca visitadas. A tabela
zerada desempata pela primeira ação, e o agente empata com a ordem fixa.

`RelativePriorityEnv` guarda `(sinal(c − r), c > 0, r > 0, posto da edição
pendente, passos)`. O par (1,3) cai no mesmo estado que (2,3), que já foi visto.
O **posto da edição pendente** é essencial: sem ele, o estado depois de propor
é o mesmo para as duas escolhas, a recompensa da validação se mistura e a
semente 44 aprendeu errado (32/40). O agente não recebe a regra "maior
primeiro"; ele a aprende pela recompensa.

## 2. Estado v3 (`backend/app/environment/securecode.py`, `STATE_SCHEMA = 3`)

O novo estado é `(correções aplicáveis, último resultado, passos restantes, edição pendente)`,
com 32 × 5 × 7 × 2 = 2.240 posições. Saíram a máscara de alertas (quase igual à
de aplicáveis), a contagem de alertas e o status, que não mudavam a decisão.
Na validação cruzada (4 folds × 3 sementes), nenhuma ação caiu em estado nunca
visto. A recompensa média (0,278) é exatamente o ótimo teórico
`(67 × 7 + 22 × 1 − 365 × 1) / 454`.

## 3. Várias vulnerabilidades por arquivo (`training/multi_repair.py`)

O experimento concatena 2 ou 3 arquivos OWASP vulneráveis com correções
diferentes. Os casos de treino vêm só do split de treino, e os de avaliação, de
validação + teste.

| Política | 2 correções | 3 correções | Estados nunca vistos |
|---|---:|---:|---:|
| Q-Learning treinado só com arquivos simples | 30/30 | 30/30 | 150 / 180 |
| Q-Learning treinado com simples + múltiplos | 30/30 | 30/30 | 0 |
| Regras | 30/30 | 30/30 | — |
| Aleatória | 0/30 | 0/30 | — |

O agente treinado só com arquivos simples acerta **pelo desempate**: com a linha
zerada, a primeira ação disponível é uma correção. O treinado com arquivos
múltiplos decide pelos valores aprendidos. Com 6 passos o orçamento é
suficiente, então a ordem não muda o resultado; a ordem é avaliada no item 1.

## 4. Exploração (`training/config.yaml`)

O `epsilon_decay` passou de 0,995 para 0,9995. Antes, 94% dos 10.000 episódios
eram quase só aproveitamento.

## 5. Correções para CWE-78 e CWE-94 (`backend/app/transformations/registry.py`)

- **Ação 1 (comando):** `f"echo {bar}"` passado a um shell (`shell=True` ou
  argv `sh -c`) vira `f"echo {shlex.quote(bar)}"`, e `import subprocess` vira
  `import subprocess, shlex`. O valor chega ao shell como um único argumento
  literal. Escopo: shell POSIX; a aspa do `cmd.exe` não está certificada.
- **Ação 2 (código):** `eval(nome)` vira `ast.literal_eval(nome)`, com `import ast`
  após o primeiro import do módulo. `exec` não tem troca segura e não é reescrito.
- O validador (`backend/app/validation/checks.py`) reconstrói a AST esperada e
  confere a propriedade em cada ponto editado: `shlex.quote` no valor, nenhum
  `eval` restante. Qualquer outra mudança é rejeitada.

Cobertura: 13/13 positivos de CWE-78 e 9/20 de CWE-94 (os outros 11 usam `exec`).
**Custo:** 7 negativos de CWE-78 e 15 de CWE-94 têm exatamente a mesma forma
sintática dos positivos, e a diferença está no fluxo de dados. O agente também
os altera: 22 dos 293 arquivos seguros (7,5%). É endurecimento desnecessário,
não quebra.

Na API, o arquivo de CWE-78 do OWASP sai como "parcial": o valor foi escapado,
mas a chamada ainda usa shell, e a análise estática continua emitindo o alerta.

## 6. Q-Learning linear (`backend/app/agents/linear_q.py`)

`Q(s, a) = w_a · x(s)`, com atualização semi-gradiente e a mesma interface do
agente tabular (`act`, `update`, `decay`, `visits`). Na priorização,
`x(s) = [1, c/3, r/3, pendentes/3, passos/2]`. Os pesos são compartilhados, então
o valor aprendido em (2,3) se estende para (1,3). Nos pares inéditos, o agente
passa por 16 estados nunca vistos e mesmo assim acerta 24/24.

## Reprodução

```bash
.venv/bin/python training/train.py
.venv/bin/python training/evaluate.py --split validation
.venv/bin/python training/evaluate.py --split test
.venv/bin/python training/cross_validate.py
.venv/bin/python -m training.repair_priority
.venv/bin/python training/multi_repair.py
.venv/bin/python scripts/inspect_dataset.py && .venv/bin/python scripts/report_results.py
.venv/bin/python training/plots.py && .venv/bin/python -m scripts.export_dashboard_metrics artifacts/metrics
.venv/bin/python -m pytest -q backend/tests
```

## Limites

- Os experimentos de priorização e de vários arquivos usam casos sintéticos ou
  montados, e o estado relativo foi desenhado para esta tarefa.
- No OWASP, o Q-Learning empata com a política por regras: a política ótima é
  simples.
- O estado não representa fluxo de dados, daí as alterações em arquivos seguros.
- A validação é local: não há prova funcional.
- A avaliação é exploratória num corpus já inspecionado.

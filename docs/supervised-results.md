# Resultados supervisionados — avaliação exploratória

Execução concluída sobre 454 arquivos. Cada política possui uma predição fora do treino por ID. Quatro folds por grupos; seleção por macro-F1 na validação interna, seguida de reajuste em treino + validação antes da inferência externa. O teste não seleciona hiperparâmetros.

| Representação | Política | Precision | Recall | F1 positivo | FP | FN |
|---|---|---:|---:|---:|---:|---:|
| raw | majority | 0.0000 | 0.0000 | 0.0000 | 0 | 161 |
| raw | ast_rules | 0.8032 | 0.9379 | 0.8653 | 37 | 10 |
| raw | logistic | 0.8278 | 0.9255 | 0.8739 | 31 | 12 |
| raw | linearsvc | 0.8500 | 0.9503 | 0.8974 | 27 | 8 |
| cleaned | majority | 0.0000 | 0.0000 | 0.0000 | 0 | 161 |
| cleaned | ast_rules | 0.8032 | 0.9379 | 0.8653 | 37 | 10 |
| cleaned | logistic | 0.8556 | 0.9565 | 0.9032 | 26 | 7 |
| cleaned | linearsvc | 0.8701 | 0.9565 | 0.9112 | 23 | 7 |

## Interpretação

O resultado inicial favorece a representação normalizada: ambos os classificadores melhoram precision e recall em relação às regras AST neste corpus. LinearSVC limpo alcança F1 0,9112, frente a 0,8653 das regras, reduzindo falsos positivos de 37 para 23 e falsos negativos de 10 para 7. Isso apoia continuar a investigação e integração, mas não constitui confirmação independente nem permite escolher o modelo de produção pelos testes externos.

A versão anterior tinha um erro de agregação: somente o classificador vencedor em cada fold era avaliado. A correção avalia cada família nos quatro folds, garantindo 454 IDs distintos por política/representação.

## Limitações e pendências

- O corpus já era conhecido; não há avaliação externa independente.
- Normalização remove comentários/docstrings e substitui IDs BenchmarkTest, rotas de categoria e sufixos gerados longos. Os nomes das APIs são preservados. Literais com sufixos semelhantes também podem mudar: avaliar esse limite antes de servir a transformação como ferramenta geral.
- Tokenização conserva os 35 arquivos incompatíveis com AST Python 3.11; não há fallback para código bruto nem exclusão desses casos.
- A auditoria inicial em audit.json precede esta normalização; a checagem adicional de hashes normalizados impede colisões entre partições, mas similaridade aproximada ainda requer investigação.
- Tempos registrados são de uma chamada em lote, sem aquecimento; não são um benchmark de latência confiável. Baselines têm tempo ausente, representado como zero pelo resumo atual; não interpretar como execução instantânea.
- API, frontend e modelo persistido supervisionado ainda não foram implementados; o Q-Learning continua em uso.

## Reprodução

```bash
.venv/bin/pip install -r requirements.supervised.txt
.venv/bin/python scripts/audit_supervised.py
.venv/bin/python training/supervised.py
```

Artefatos: artifacts/supervised/evaluation.json contém trajetórias de predições, configurações por fold e métricas por CWE. datasets/manifests/supervised/folds.json preserva as partições e o hash do script.

## Integração demonstrativa

O script `training/fit_supervised.py` seleciona entre as duas famílias e seis
configurações por família na validação demonstrativa, sem ler testes ou métricas CV.
Escolha observada: LinearSVC, C=1, class_weight=balanced, macro-F1 de validação 0,9286.
Reajuste final usa train+validation. Pipeline e metadados ficam em model.joblib/model.json.

A API `/api/v1/analyze` retorna `classification` junto de AST e Bandit. A interface
apresenta previsão, modelo, versão e aviso, e mostra divergências com AST. Q-Learning
continua selecionando correções. A integração não equivale a confirmação externa.
As pendências metodológicas listadas acima (similaridade aproximada e latência)
continuam abertas; a integração substitui a antiga indicação de que API e frontend
ainda não estavam implementados.

## Comparação com MLP (exploratória, posterior)

Script: `training/supervised_mlp.py --seeds ...` → `artifacts/supervised/mlp.json` (não altera `evaluation.json`;
mescla sementes já executadas). Mesmos folds (hash conferido), mesma limpeza e mesmo TF-IDF. `MLPClassifier`
com 64 neurônios ocultos, alpha em {1e-4, 1e-2, 1}, adam, 200 iterações, sementes 42/43/44.
Execução curta: três configurações (as famílias lineares tiveram seis); 22 dos 24 ajustes finais atingiram o
limite de iterações sem convergência formal. Adicionado após os resultados lineares serem conhecidos.
Tempo observado: ~10 min (semente 42) e ~8 min (sementes 43 e 44 juntas) em 8 núcleos.

| Representação | Política | Precision | Recall | F1 positivo | FP | FN |
|---|---|---:|---:|---:|---:|---:|
| raw | mlp (média ± DP, 3 sementes) | 0.8462 ± 0.0015 | 0.6832 ± 0.0203 | 0.7558 ± 0.0118 | 20,0 | 51,0 |
| cleaned | mlp (média ± DP, 3 sementes) | 0.8911 ± 0.0031 | 0.9317 ± 0.0088 | 0.9109 ± 0.0054 | 18,3 | 11,0 |
| cleaned | linearsvc (referência, determinístico) | 0.8701 | 0.9565 | 0.9112 | 23 | 7 |

F1 do MLP limpo por semente: 0,918 / 0,906 / 0,909. A vantagem observada só na semente 42 desaparece
na média: MLP e LinearSVC empatam em F1 no código limpo. O MLP tem menos falsos positivos (≈18 contra 23) e
mais falsos negativos (11 contra 7). McNemar MLP × LinearSVC por semente: p = 0,66 / 1,00 / 1,00.
No código bruto o MLP perde recall (0,68). A aplicação continua servindo o LinearSVC.
Resultados exibidos na aba Experimentos (`GET /api/v1/model/supervised`).

## Sondagem de overfitting (exploratória, posterior)

`training/overfitting_probe.py` compara, nos mesmos quatro folds agrupados e apenas
com código limpo, o LinearSVC da configuração demonstrativa (`C=1`, peso balanceado),
um LinearSVC mais regularizado (`C=0,1`, peso balanceado) e Complement Naive Bayes
(`alpha` em {0,1; 1; 10}, escolhido pelo macro-F1 da validação interna). Cada TF-IDF
é ajustado somente com o treino; depois da seleção, o modelo é reajustado em
treino + validação para a predição externa. As métricas de treino e validação abaixo
são do ajuste inicial, antes desse reajuste. Os resultados foram obtidos com
Python 3.14.7 e scikit-learn 1.9.1, sobre os 454 exemplos oficiais locais.

| Modelo | F1 treino médio | F1 validação médio | F1 teste médio | F1 teste agregado | FP | FN |
|---|---:|---:|---:|---:|---:|---:|
| LinearSVC C=1 | 0,9304 | 0,9025 | 0,9086 | 0,9107 | 28 | 3 |
| LinearSVC C=0,1 | 0,8432 | 0,7409 | 0,8361 | 0,8378 | 36 | 19 |
| ComplementNB | 0,7810 | 0,6349 | 0,7423 | 0,7412 | 36 | 45 |

A diferença treino–validação do LinearSVC fixo é de 0,028 ponto de F1 e a
diferença treino–teste médio é de 0,022. Há perda de generalização mensurável,
mas os dados não sustentam trocar o modelo atual por uma destas duas alternativas.
O F1 agregado de 0,9107 do modelo fixo difere do 0,9112 do experimento original,
que selecionava a configuração do LinearSVC por fold. A comparação acima não é
uma nova avaliação independente: corpus, folds e resultados anteriores já eram
conhecidos. O próximo passo com maior valor é avaliação externa em outro projeto
Python com rótulos equivalentes e licença verificável, após congelar o modelo e
checar duplicatas entre fontes. Até lá, não há medida confiável do desempenho fora
do OWASP Benchmark.

Reprodução: `.venv/bin/python training/overfitting_probe.py`. As configurações,
métricas por fold, predições externas e hashes estão em
`artifacts/supervised/overfitting_probe.json`. O modelo servido não foi alterado.

## Transferência para outra fonte Python — CodeDNA v0.1.0

Avaliei o modelo **já treinado e congelado**, sem reajuste ou escolha de limiar,
nos exemplos das configurações `official` e `official_3c1` do
[CodeDNA v0.1.0](https://huggingface.co/datasets/Helinity/python-security-benchmark).
São 115 exemplos elegíveis segundo os autores, dos quais **21** têm uma das cinco
CWEs do classificador: 12 CWE-89, 7 CWE-78 e 2 CWE-614 (9 rotulados inseguros,
12 seguros). Não há CWE-94 nem CWE-330 nesse recorte. Usei apenas `code` ou o
conteúdo concatenado de `code_files`; metadados, explicações e correções não
entraram no modelo. Não executei os arquivos. Release `v0.1.0`, commit
`1340dfb3f083a964aff2a613de6bfe0f7514c3d1`, licença Apache-2.0.

| Método nos 21 casos | TP | FN | TN | FP | Precision | Recall | F1 positivo |
|---|---:|---:|---:|---:|---:|---:|---:|
| LinearSVC servido | 0 | 9 | 12 | 0 | 0,000 | 0,000 | 0,000 |
| Regra AST anterior | 7 | 2 | 10 | 2 | 0,778 | 0,778 | 0,778 |

O LinearSVC previu negativo para **todos** os 21 casos, em ambas as configurações
e nos subconjuntos de validação e teste da fonte. As margens de decisão foram de
−1,610 a −0,130; nenhuma ficou exatamente no limiar. Não houve duplicata exata
de código normalizado entre esses 115 exemplos e o treino local. Nos 21 exemplos
do escopo, o vetorizador reconheceu em média 44,9 atributos, frente a 265,7
no teste local do modelo. A similaridade cosseno média com o vizinho mais próximo
do treino foi 0,325, frente a 0,827 no teste local. Isso é evidência forte de
mudança de distribuição e de dependência do estilo do OWASP Benchmark. A alta
similaridade local também sugere variantes de template próximas mesmo após o
agrupamento; não prova vazamento de rótulo. Dos 94 exemplos externos fora do
escopo, 48 receberam predição positiva; **não** os contei como falsos positivos,
pois suas CWEs não correspondem à tarefa binária definida para este modelo.

O CodeDNA usa exemplos sintéticos pequenos e, segundo seus autores, os rótulos
ainda não têm revisão humana independente. Também há diferença de unidade:
alguns casos têm dois arquivos e contratos de execução próprios, enquanto o
treino OWASP é por arquivo. Logo, a medição demonstra uma falha de transferência
nesse conjunto e não estima uma taxa geral de falhas em projetos reais. A
[pesquisa VUDENC](https://arxiv.org/abs/2201.08441) disponibiliza código e dados
Python de correções reais, mas sua unidade é trecho de código; esses rótulos não
podem ser adicionados diretamente ao treino por arquivo sem nova curadoria.

Conclusão prática: o F1 local alto **não sustenta** usar o LinearSVC isoladamente
como detector geral de Python. Não há justificativa para trocar automaticamente
para a regra AST com base em só 21 casos, embora ela seja uma baseline externa
mais forte aqui. Para a próxima versão, congelar primeiro um conjunto externo
de avaliação com rótulos por arquivo e exemplos suficientes por CWE; auditar
famílias quase duplicadas entre fontes; depois considerar treino com mais
projetos e comparar LinearSVC, regras e uma combinação calibrada usando apenas
validação interna. Não treinar no recorte externo já inspecionado e chamá-lo de
teste independente. Essa era a situação antes da integração descrita abaixo.

Reprodução: `.venv/bin/python training/external_probe.py`. O arquivo
`artifacts/supervised/external_probe.json` contém a origem fixa, hash do modelo,
predições por ID e métricas; o clone da fonte em `datasets/raw/CodeDNA` é ignorado
pelo Git.

## Integração de triagem por domínio (posterior ao teste externo)

Depois de inspecionar os erros externos, refinei a regra SQL: consulta montada
com interpolação dinâmica é sinalizada mesmo quando outro parâmetro é vinculado;
consultas literais passadas a `sqlalchemy.text()` e identificadores obtidos de
um mapa constante ou enumeração não são sinalizados. Essa mudança é **pós-hoc**.
Nos 454 exemplos OWASP, a regra refinada teve TP=161, FN=0, FP=40, TN=253;
nos 21 exemplos CodeDNA teve TP=8, FN=1, FP=0, TN=12. O caso não detectado
é um cookie `SimpleCookie` sem atributo `Secure`; a ausência do atributo sem
contexto de uso sensível não foi convertida em regra genérica.

A classificação servida agora mede a similaridade cosseno do arquivo com os
401 vetores de treino do modelo congelado. Com similaridade abaixo de 0,5,
usa alertas AST para sinalizar um possível positivo; na ausência de alerta,
retorna `inconclusive`, nunca “não identificada pelo modelo”. Acima desse
limiar, mantém o LinearSVC anterior. O limiar foi escolhido após observar o
CodeDNA; **não** é uma calibração validada independentemente. Nos 53 arquivos
do teste local demonstrativo, a similaridade mínima foi 0,661 e todos seguiram
o caminho LinearSVC. Nos 21 casos externos, 8 vulneráveis receberam alerta e
os demais 13 resultados ficaram inconclusivos (1 vulnerável, 12 seguros).
Isso melhora a triagem sem fingir que ausência de alerta comprova segurança.

`training/fit_reference.py` empacota os vetores de treino em `reference.joblib`
e registra hash, número de exemplos e limiar em `model.json`. O classificador
confere a integridade antes da inferência. A fonte externa continua fora do
treinamento. O resultado pós-hoc não deve ser apresentado como avaliação
independente da versão híbrida; ela precisa de novos projetos rotulados antes
de ser declarada confiável.

Verificação neste ambiente Python 3.14: 44 testes de classificador/API/regras
passaram. A suíte completa teve 51 aprovações e três falhas antigas em
`test_expansion.py`: o clone OWASP não está em `datasets/raw/BenchmarkPython`
nesta cópia, e duas contagens fixas de transformações diferem quando o parser
é o Python 3.14 em vez do Python 3.11 do experimento original.

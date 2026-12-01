<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type Dataset, type Dashboard, type Supervised, type ModelComparison, type MultiRepair } from '$lib/api';
  import Chart from '$lib/Chart.svelte';
  type Run = 'current' | 'v2' | 'original';
  const runPaths: Record<Run, string> = { current: 'model/metrics/current', v2: 'model/metrics/v2', original: 'model/metrics/original' };
  const transforms: Record<Run, number> = { current: 5, v2: 3, original: 3 };
  let comparison = $state<ModelComparison | null>(null);
  let multi = $state<MultiRepair | null>(null);
  const families: Record<string, string> = { ast_rules: 'Regras AST (sem treino)', majority: 'Classe majoritária', logistic: 'Regressão logística', linearsvc: 'LinearSVC', mlp: 'MLP (32 neurônios)', rbf_svm: 'SVM RBF', complement_nb: 'ComplementNB' };
  const multiNames: Record<string, string> = { q_learning_singles: 'Q-Learning · treinado só com arquivos simples', q_learning_multi: 'Q-Learning · treinado com arquivos múltiplos', rule_based: 'Regras fixas', random: 'Aleatório' };
  let multiRows = $derived(multi ? multi.results.filter(r => String(r.seed) === seed) : []);
  const f2 = (v: number | null) => v === null ? '—' : v.toFixed(2).replace('.', ',');
  let compFamilies = $derived(comparison ? [...new Set(comparison.results.filter(r => r.family !== 'majority' && r.family !== 'ast_rules').map(r => r.family))] : []);
  const compRow = (family: string, rep: string) => comparison?.results.find(r => r.family === family && r.representation === rep);
  let selectedRun = $state<Run>('current');
  let reports = $state<Partial<Record<Run, Dashboard>>>({});
  let runErrors = $state<Partial<Record<Run, string>>>({});
  let data = $derived(reports[selectedRun]);
  let dataset = $state<Dataset | null>(null);
  let datasetError = $state('');
  let error = $derived(datasetError || runErrors[selectedRun]);
  let supervised = $state<Supervised | null>(null);
  let supervisedError = $state('');
  let representation = $state<'cleaned' | 'raw'>('cleaned');
  const classNames: Record<string,string> = { majority: 'Classe majoritária', ast_rules: 'Regras AST', logistic: 'TF-IDF + Regressão Logística', linearsvc: 'TF-IDF + LinearSVC', mlp: 'TF-IDF + MLP' };
  let supRows = $derived(supervised ? supervised.summary.filter(r => r.representation === representation && r.policy !== 'mlp') : []);
  let mlpSeeds = $derived(supervised ? supervised.summary.filter(r => r.representation === representation && r.policy === 'mlp') : []);
  let mlpAgg = $derived(supervised?.mlp?.across_seeds?.[representation] ?? null);
  let bestF1 = $derived(Math.max(0, ...supRows.map(r => r.metrics.f1_positive), mlpAgg?.metrics_mean?.f1_positive ?? 0));
  let mlpCwe = $derived(mlpSeeds.length ? Object.keys(mlpSeeds[0].by_cwe).map(cwe => [cwe, mlpSeeds.reduce((a, r) => a + r.by_cwe[cwe].f1_positive, 0) / mlpSeeds.length] as [string, number]) : []);
  let mlpFolds = $derived(supervised ? supervised.fold_selection.filter(f => f.policy === 'mlp' && f.representation === representation) : []);
  const pm = (k: 'precision' | 'recall' | 'f1_positive' | 'macro_f1' | 'balanced_accuracy') => mlpAgg?.metrics_mean ? `${num(mlpAgg.metrics_mean[k])} ± ${mlpAgg.metrics_std[k].toFixed(3).replace('.', ',')}` : '—';
  const num = (v: number) => v.toFixed(4).replace('.', ',');
  let seed = $state('');
  let fold = $state('all');
  let cvRows = $derived(data ? (fold === 'all' ? data.cross_validation.pooled : data.cross_validation.experiments.filter(e => String(e.fold) === fold)).filter(e => String(e.seed) === seed) : []);
  const percent = (v: number | null) => v === null ? 'Não verificado' : `${(100*v).toFixed(1)}%`;
  const names: Record<string,string> = { random: 'Aleatório', rule_based: 'Regras fixas', q_learning: 'Q-Learning' };

  async function loadRun(run: Run) {
    runErrors[run] = '';
    try {
      const report = reports[run] ?? await api<Dashboard>(runPaths[run]);
      reports[run] = report;
      if (selectedRun !== run) return;
      if (!report.training.runs.some(item => String(item.seed) === seed)) {
        seed = String(report.training.selected_seed);
      }
      if (fold !== 'all' && !report.cross_validation.folds.some(item => String(item.fold) === fold)) {
        fold = 'all';
      }
    } catch (e) { runErrors[run] = String(e); }
  }

  function chooseRun(event: Event & { currentTarget: HTMLSelectElement }) {
    const value = event.currentTarget.value;
    selectedRun = value === 'v2' || value === 'original' ? value : 'current';
    void loadRun(selectedRun);
  }

  onMount(() => {
    void loadRun(selectedRun);
    void api<Dataset>('dataset/info').then(result => { dataset = result; }).catch(e => { datasetError = String(e); });
    void api<Supervised>('model/supervised').then(result => { supervised = result; }).catch(e => { supervisedError = String(e); });
    void api<ModelComparison>('model/comparison').then(result => { comparison = result; }).catch(e => { supervisedError = String(e); });
    void api<MultiRepair>('experiments/multi-repair').then(result => { multi = result; }).catch(() => { multi = null; });
  });
</script>
<section class="intro"><div><p class="eyebrow">02 / EVIDÊNCIA EXPERIMENTAL</p><h1>Aprendizado em números.<br/><span>Limites à vista.</span></h1><p class="lead">Três políticas, os mesmos exemplos de teste. Métricas calculadas a partir de execuções registradas.</p></div><aside class="scope"><span class="dot"></span> Experimento reproduzível<p>Validação de propriedades locais.<br/>Equivalência funcional não verificada.</p></aside></section>
<div class="section-heading">
  <label>Execução do Q-Learning
    <select value={selectedRun} onchange={chooseRun}>
      <option value="current">Atual · estado v3 e 5 correções</option>
      <option value="v2">Anterior · ações compatíveis (v2)</option>
      <option value="original">Original</option>
    </select>
  </label>
</div>
{#if error}<p class="error" role="alert">{error}</p>{:else if !data || !dataset}<p class="notice" aria-live="polite">Carregando artefatos do experimento…</p>{:else}
  <div class="stats"><div><span>Dataset oficial</span><strong>{dataset.total.toLocaleString('pt-BR')}</strong><small>OWASP Benchmark Python {dataset.version}</small></div><div><span>Casos no escopo</span><strong>{dataset.selected}</strong><small>5 categorias CWE</small></div><div><span>Episódios por semente</span><strong>{data.training.runs[0].episodes.toLocaleString('pt-BR')}</strong><small>{data.training.runs.length} sementes</small></div><div><span>Casos tratáveis no corpus</span><strong>{data.cross_validation.pooled[0]?.metrics.treatable}</strong><small>{transforms[selectedRun]} transformações no ambiente</small></div></div>
  <section class="panel"><div class="panel-heading flex-wrap gap-3"><h2>Validação cruzada por grupos</h2><label>Partição <select bind:value={fold}><option value="all">Todos os folds (fora do treino)</option>{#each data.cross_validation.folds as f}<option value={String(f.fold)}>Fold {f.fold + 1}</option>{/each}</select></label></div>
    <p class="notice">{data.cross_validation.examples} exemplos · {data.cross_validation.groups} grupos · {data.cross_validation.folds.length} folds · {data.training.runs.length} sementes. Cada caso aparece no teste uma vez por semente. Avaliação exploratória no mesmo corpus.</p>
    <div class="table-scroll"><table><thead><tr><th>Política / semente {seed}</th><th>Casos</th><th>Correções / tratáveis</th><th>Correções / positivos</th><th>Alterações indevidas</th><th>Ações médias</th><th>Recompensa média</th><th>Ações em estados não visitados</th></tr></thead><tbody>{#each cvRows as exp}<tr><td><strong>{names[exp.policy]}</strong></td><td>{exp.metrics.examples}</td><td>{exp.metrics.validated}/{exp.metrics.treatable} · {percent(exp.metrics.treatable_correction_rate)}</td><td>{percent(exp.metrics.validated_correction_rate)}</td><td>{percent(exp.metrics.unnecessary_change_rate)}</td><td>{exp.metrics.mean_actions.toFixed(3)}</td><td>{exp.metrics.mean_reward.toFixed(3)}</td><td>{exp.policy === 'q_learning' ? exp.metrics.unseen_state_actions : 'Não se aplica'}</td></tr>{/each}</tbody></table></div>
    <details class="p-6"><summary>Distribuição das partições (total / tratáveis)</summary><div class="table-scroll"><table><thead><tr><th>Fold</th><th>Treino</th><th>Validação</th><th>Teste</th></tr></thead><tbody>{#each data.cross_validation.folds as f}<tr><td>{f.fold+1}</td><td>{f.train.count} / {f.train.treatable}</td><td>{f.validation.count} / {f.validation.treatable}</td><td>{f.test.count} / {f.test.treatable}</td></tr>{/each}</tbody></table></div></details>
  </section>
  {#if multi && selectedRun === 'current'}<section class="panel mt-6"><div class="panel-heading"><h2>Arquivos com várias vulnerabilidades</h2><span class="badge">Semente {seed}</span></div>
    <p class="notice">2 ou 3 arquivos OWASP vulneráveis, com correções diferentes, concatenados num só. Treino com {multi.train_multi_cases} casos montados só do split de treino; avaliação com {multi.evaluation_cases['2']} + {multi.evaluation_cases['3']} casos montados de validação e teste. Orçamento de 6 passos.</p>
    <div class="table-scroll"><table><thead><tr><th>Política</th><th>Correções por arquivo</th><th>Arquivos completos</th><th>Correções validadas</th><th>Ações médias</th><th>Recompensa média</th><th>Ações em estados não visitados</th></tr></thead><tbody>{#each multiRows as r}<tr><td><strong>{multiNames[r.policy] ?? r.policy}</strong></td><td>{r.repairs_per_file}</td><td>{r.fully_treated}/{r.cases}</td><td>{r.validated_repairs}</td><td>{r.mean_actions.toFixed(2)}</td><td>{r.mean_reward.toFixed(2)}</td><td>{r.policy.startsWith('q_learning') ? r.unseen_state_actions : 'Não se aplica'}</td></tr>{/each}</tbody></table></div>
    <p class="notice">O agente treinado só com arquivos simples passa por estados nunca vistos e acerta pelo desempate (a primeira ação disponível é uma correção); o treinado com arquivos múltiplos decide pelos valores aprendidos.</p>
  </section>{/if}
  {#if comparison}<section class="panel mt-6"><div class="panel-heading"><h2>Classificação supervisionada · palavras × atributos de sink</h2><span class="badge">Modelo servido: LinearSVC por atributos de sink</span></div>
    <p class="notice">F1 da classe vulnerável. Validação cruzada em 4 folds por grupos (454 arquivos OWASP): média de treino, validação e teste. Externos aplicados sem retreinar, após ajuste em treino + validação do modelo demonstrativo (401 arquivos): CodeDNA (21) e CyberNative (90).</p>
    <div class="table-scroll"><table><thead><tr><th>Modelo</th><th>Palavras · treino</th><th>Palavras · validação</th><th>Palavras · teste</th><th>Palavras · CodeDNA</th><th>Palavras · CyberNative</th><th>Sinks · treino</th><th>Sinks · validação</th><th>Sinks · teste</th><th>Sinks · CodeDNA</th><th>Sinks · CyberNative</th></tr></thead><tbody>
      {#each compFamilies as family}{@const w = compRow(family, 'words')}{@const k = compRow(family, 'sinks')}<tr><td><strong>{families[family] ?? family}</strong>{#if family === 'linearsvc'} <span class="badge">Servido</span>{/if}</td><td>{f2(w?.train ?? null)}</td><td>{f2(w?.validation ?? null)}</td><td>{f2(w?.test ?? null)}</td><td>{f2(w?.codedna ?? null)}</td><td>{f2(w?.cybernative ?? null)}</td><td>{f2(k?.train ?? null)}</td><td>{f2(k?.validation ?? null)}</td><td>{f2(k?.test ?? null)}</td><td>{f2(k?.codedna ?? null)}</td><td>{f2(k?.cybernative ?? null)}</td></tr>{/each}
      {#each comparison.results.filter(r => r.family === 'ast_rules') as r}<tr><td><strong>{families.ast_rules}</strong></td><td>—</td><td>—</td><td>{f2(r.test)}</td><td>{f2(r.codedna)}*</td><td>{f2(r.cybernative)}</td><td colspan="5">—</td></tr>{/each}
    </tbody></table></div>
    <p class="notice">Com palavras, todos os modelos decoram o estilo do benchmark (treino até 0,98) e quase todos zeram o CodeDNA. Com atributos de sink, treino ≈ validação ≈ teste e o desempenho se mantém fora do OWASP. * Regra AST refinada depois de inspecionar o CodeDNA. As fontes externas já tinham sido examinadas: evidência pós-hoc, não confirmação independente.</p>
  </section>{/if}
  <section class="panel mt-6"><details><summary class="p-6"><strong>Experimento original · TF-IDF de palavras (lineares × MLP)</strong></summary><div class="panel-heading"><h2>Classificação supervisionada · Lineares × MLP</h2><label>Representação <select bind:value={representation}><option value="cleaned">Código limpo</option><option value="raw">Código bruto</option></select></label></div>
    {#if supervisedError}<p class="error" role="alert">{supervisedError}</p>{:else if !supervised}<p class="notice">Carregando resultados supervisionados…</p>{:else}
    <p class="notice">Classificação binária por arquivo (vulnerável × não vulnerável), {supervised.examples} exemplos, {supervised.folds} folds por grupos, predições fora do treino. Seleção de hiperparâmetros por macro-F1 na validação interna; teste não usado na seleção. {#if supervised.mlp}MLP: comparação posterior aos resultados lineares, {supervised.mlp.seeds.length} semente(s) ({supervised.mlp.seeds.join('/')}), média ± desvio-padrão entre sementes; grid de {supervised.mlp.grid.length} configurações (64 neurônios ocultos; alpha {supervised.mlp.grid.map(g => g.alpha).join(' / ')}).{:else}Resultados do MLP indisponíveis: execute <code>training/supervised_mlp.py</code>.{/if}</p>
    <div class="table-scroll"><table><thead><tr><th>Modelo</th><th>Precision</th><th>Recall</th><th>F1 positivo</th><th>Macro-F1</th><th>Acurácia balanceada</th><th>FP</th><th>FN</th><th>F1 por fold</th></tr></thead><tbody>{#each supRows as r}<tr><td><strong>{classNames[r.policy] ?? r.policy}</strong>{#if r.metrics.f1_positive === bestF1 && bestF1 > 0} <span class="badge">Melhor F1</span>{/if}</td><td>{num(r.metrics.precision)}</td><td>{num(r.metrics.recall)}</td><td>{num(r.metrics.f1_positive)}</td><td>{num(r.metrics.macro_f1)}</td><td>{num(r.metrics.balanced_accuracy)}</td><td>{r.metrics.confusion.fp}</td><td>{r.metrics.confusion.fn}</td><td class="mono">{r.fold_f1.map(v => v.toFixed(2)).join(' · ')}</td></tr>{/each}{#if mlpAgg?.metrics_mean}<tr><td><strong>TF-IDF + MLP</strong> <small>(média de {mlpSeeds.length} sementes)</small>{#if mlpAgg.metrics_mean.f1_positive === bestF1} <span class="badge">Melhor F1</span>{/if}</td><td>{pm('precision')}</td><td>{pm('recall')}</td><td>{pm('f1_positive')}</td><td>{pm('macro_f1')}</td><td>{pm('balanced_accuracy')}</td><td>{mlpAgg.fp_mean.toFixed(1)}</td><td>{mlpAgg.fn_mean.toFixed(1)}</td><td class="mono">F1 por semente: {mlpAgg.f1_by_seed.map(v => v.toFixed(3)).join(' · ')}</td></tr>{/if}</tbody></table></div>
    {#if mlpSeeds.length}<details class="p-6"><summary>MLP por semente</summary><div class="table-scroll"><table><thead><tr><th>Semente</th><th>Precision</th><th>Recall</th><th>F1 positivo</th><th>FP</th><th>FN</th><th>F1 por fold</th></tr></thead><tbody>{#each mlpSeeds as r}<tr><td>{r.seed}</td><td>{num(r.metrics.precision)}</td><td>{num(r.metrics.recall)}</td><td>{num(r.metrics.f1_positive)}</td><td>{r.metrics.confusion.fp}</td><td>{r.metrics.confusion.fn}</td><td class="mono">{r.fold_f1.map(v => v.toFixed(2)).join(' · ')}</td></tr>{/each}</tbody></table></div></details>{/if}
    <div class="p-6 space-y-6"><h3>F1 positivo por CWE</h3>{#each supRows.filter(r => ['linearsvc','logistic','ast_rules'].includes(r.policy)) as r}<div><h3>{classNames[r.policy] ?? r.policy}</h3>{#each Object.entries(r.by_cwe) as [cwe,m]}<div class="bar-row"><span>CWE-{cwe}</span><div class="bar-track"><div style={`width:${m.f1_positive*100}%`}></div></div><span>{m.f1_positive.toFixed(2)}</span></div>{/each}</div>{/each}{#if mlpCwe.length}<div><h3>TF-IDF + MLP (média de {mlpSeeds.length} sementes)</h3>{#each mlpCwe as [cwe,f1]}<div class="bar-row"><span>CWE-{cwe}</span><div class="bar-track"><div style={`width:${f1*100}%`}></div></div><span>{f1.toFixed(2)}</span></div>{/each}</div>{/if}</div>
    {#if mlpFolds.length}<details class="p-6"><summary>Configuração do MLP escolhida em cada fold</summary><div class="table-scroll"><table><thead><tr><th>Semente</th><th>Fold</th><th>Camadas ocultas</th><th>alpha</th><th>Macro-F1 validação</th><th>F1 teste</th><th>Convergiu</th></tr></thead><tbody>{#each mlpFolds as f}<tr><td>{f.seed}</td><td>{f.fold+1}</td><td>{JSON.stringify(f.selection.hidden_layer_sizes)}</td><td>{f.selection.alpha}</td><td>{num(Number(f.selection.validation_macro_f1))}</td><td>{num(f.metrics.f1_positive)}</td><td>{f.converged ? 'Sim' : 'Não (limite de iterações)'}</td></tr>{/each}</tbody></table></div></details>{/if}
    <p class="notice">Experimento original com TF-IDF de palavras, antes da correção do overfitting. F1 de classificação não é comparável à taxa de correção do Q-Learning. A aplicação agora serve o LinearSVC por atributos de sink (tabela acima).</p>
    {/if}
  </details></section>
  <div class="section-heading"><h2>Treinamento desta execução</h2><label>Semente <select bind:value={seed}>{#each data.training.runs as run}<option value={String(run.seed)}>{run.seed}</option>{/each}</select></label></div>
  <section class="panel"><Chart rows={data.curves[seed] || []} metric="reward" title="Recompensa média · janela de 100 episódios"/><div class="grid md:grid-cols-2"><Chart rows={data.curves[seed] || []} metric="epsilon" title="Exploração · epsilon"/><Chart rows={data.curves[seed] || []} metric="validated" title="Episódios com correção validada · janela de 100"/></div></section>
  <section class="panel mt-6"><div class="panel-heading"><h2>Comparação no conjunto de teste demonstrativo</h2><span class="badge">Semente {seed}</span></div><div class="table-scroll"><table><thead><tr><th>Política</th><th>Correções / positivos</th><th>Correções / tratáveis</th><th>Alterações indevidas</th><th>Ações médias</th><th>Recompensa média</th></tr></thead><tbody>{#each data.evaluation.experiments.filter(e => String(e.seed) === seed) as exp}<tr><td><strong>{names[exp.policy]}</strong></td><td>{percent(exp.metrics.validated_correction_rate)} ({exp.metrics.validated}/{exp.metrics.positives})</td><td>{percent(exp.metrics.treatable_correction_rate)}</td><td>{percent(exp.metrics.unnecessary_change_rate)}</td><td>{exp.metrics.mean_actions.toFixed(2)}</td><td>{exp.metrics.mean_reward.toFixed(2)}</td></tr>{/each}</tbody></table></div><p class="notice">Regressões funcionais e sucesso completo: não verificados. A correção validada atesta somente a propriedade local modificada. Este holdout é secundário; a avaliação principal usa os quatro folds acima.</p></section>
  <div class="grid lg:grid-cols-2 gap-6 mt-6"><section class="panel"><div class="panel-heading"><h2>Correções por categoria</h2></div><div class="p-6 space-y-6">{#each cvRows as exp}<div><h3>{names[exp.policy]}</h3>{#each Object.entries(exp.by_cwe) as [cwe,m]}<div class="bar-row"><span>CWE-{cwe}</span><div class="bar-track"><div style={`width:${(m.validated_correction_rate || 0)*100}%`}></div></div><span>{m.validated}/{m.positives}</span></div>{/each}</div>{/each}</div></section>
  <section class="panel"><div class="panel-heading"><h2>Distribuição das ações</h2></div><div class="p-6 space-y-6">{#each cvRows as exp}<div><h3>{names[exp.policy]}</h3>{#each Object.entries(exp.metrics.actions) as [action,count]}<div class="action-row"><code>{action}</code><span>{count}</span></div>{/each}</div>{/each}</div></section></div>
  <section class="panel mt-6"><div class="panel-heading"><h2>Origem e protocolo</h2><a href="https://github.com/OWASP-Benchmark/BenchmarkPython">Repositório OWASP ↗</a></div><div class="p-6"><p>{dataset.dataset} · versão {dataset.version}</p><p class="mono break-all">Commit: {dataset.commit}</p><p class="mt-3">Modelo demonstrativo — Treinamento: {dataset.splits.train.count} · Validação: {dataset.splits.validation.count} · Teste: {dataset.splits.test.count}</p><p class="notice">Agrupamento heurístico por AST do fluxo. Não comprova ausência de toda similaridade. O escopo pequeno não sustenta generalização para reparo de código em produção.</p><details><summary>Distribuição original por CWE e rótulo</summary><div class="distribution">{#each Object.entries(dataset.distribution) as [key,count]}<div><span>{key}</span><strong>{count}</strong></div>{/each}</div></details><details><summary>Hiperparâmetros e recompensas</summary><pre>{JSON.stringify(data.training.runs[0].config, null, 2)}</pre></details></div></section>
{/if}

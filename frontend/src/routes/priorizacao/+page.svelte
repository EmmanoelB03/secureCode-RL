<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type PriorityGroup, type PriorityPolicy, type PriorityReport } from '$lib/api';

  const groups: { id: PriorityGroup; label: string }[] = [
    { id: 'seen_count_pairs', label: 'Combinações vistas no treino' },
    { id: 'unseen_count_pairs', label: 'Combinações inéditas' },
  ];
  const names: Record<PriorityPolicy, string> = {
    q_learning: 'Q-Learning (contagens)',
    q_learning_relative: 'Q-Learning (estado relativo)',
    linear_q: 'Q-Learning linear',
    fixed_order: 'Ordem fixa',
    largest_repair_first: 'Mais pontos corrigíveis',
  };
  const actions: Record<string, string> = {
    FIX_SECURE_COOKIE: 'Corrigir cookies',
    FIX_RANDOM_BYTES: 'Corrigir aleatoriedade',
    VALIDATE: 'Validar edição',
    STOP: 'Encerrar',
  };

  let report = $state<PriorityReport | null>(null);
  let error = $state('');
  let caseId = $state('');
  let seed = $state(42);
  let selectedCase = $derived(report?.cases.find(example => example.id === caseId));
  let seeds = $derived([...new Set(report?.results.map(row => row.seed) ?? [])]);
  let seedResults = $derived(report?.results.filter(row => row.seed === seed) ?? []);
  let comparison = $derived(seedResults.flatMap(row =>
    row.replays.filter(replay => replay.case_id === caseId).map(replay => ({ ...replay, policy: row.policy })),
  ));

  async function load() {
    error = '';
    try {
      report = await api<PriorityReport>('experiments/repair-priority');
      caseId = report.cases[0].id;
      seed = report.results[0].seed;
    } catch (failure) {
      error = failure instanceof Error ? failure.message : String(failure);
    }
  }

  onMount(load);
</script>

<svelte:head><title>Priorização de correções · SecureCode RL</title></svelte:head>

<section class="intro">
  <div>
    <h1>Priorização de correções</h1>
    <p class="lead">Compare cinco políticas no mesmo caso sintético: três aprendem por reforço e duas são regras fixas. Cada uma tem dois passos para propor e validar uma correção.</p>
  </div>
</section>

{#if error}
  <p class="error" role="alert">{error}</p>
  <button class="secondary" onclick={load}>Tentar novamente</button>
{:else if !report}
  <p class="notice" role="status">Preparando o experimento…</p>
{:else if selectedCase}
  <section class="panel">
    <div class="panel-heading flex-wrap gap-3">
      <h2>Caso de teste</h2>
      <div class="flex flex-wrap gap-3">
        <label>Combinação
          <select bind:value={caseId}>
            {#each groups as group (group.id)}
              <optgroup label={group.label}>
                {#each report.cases.filter(example => example.group === group.id) as example (example.id)}
                  <option value={example.id}>{example.cookie_sites} em cookies · {example.random_byte_sites} em aleatoriedade</option>
                {/each}
              </optgroup>
            {/each}
          </select>
        </label>
        <label>Semente <select bind:value={seed}>
          {#each seeds as value (value)}<option {value}>{value}</option>{/each}
        </select></label>
      </div>
    </div>

    <div class="table-scroll" aria-live="polite">
      <table>
        <thead><tr><th>Política</th><th>Ações</th><th>Pontos validados</th><th>Recompensa</th></tr></thead>
        <tbody>
          {#each comparison as row (row.policy)}
            <tr>
              <td><strong>{names[row.policy]}</strong></td>
              <td>{row.trace.map(step => actions[step.action] ?? step.action).join(' → ')}</td>
              <td>{row.validated_sites} / {Math.max(selectedCase.cookie_sites, selectedCase.random_byte_sites)}</td>
              <td>{row.reward}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <details class="p-6">
      <summary>Ver código do caso</summary>
      <pre>{selectedCase.code}</pre>
    </details>
  </section>

  <section class="panel mt-6">
    <div class="panel-heading"><h2>Pontos validados no conjunto de teste</h2></div>
    <div class="table-scroll">
      <table>
        <thead><tr><th>Política</th>{#each groups as group (group.id)}<th>{group.label}</th>{/each}</tr></thead>
        <tbody>
          {#each Object.entries(names) as [policy, name] (policy)}
            <tr>
              <td><strong>{name}</strong></td>
              {#each groups as group (group.id)}
                {@const row = seedResults.find(result => result.group === group.id && result.policy === policy)}
                <td>{row ? `${row.validated_sites} / ${row.max_validatable_sites}` : '—'}</td>
              {/each}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>
{/if}

// ==============================================================================
// SETOR AUTOMAÇÃO (CÂMERAS, INFRA, IOT, ALARMES) & SETOR CIBERSEGURANÇA
// ==============================================================================

let automacaoPilarAtual = 'todas';
let automacaoAtivosCache = [];
let cyberSubTabAtual = 'auditoria';
let wikiSecaoAtual = 'noticias';
let cyberChecklistCache = [];
let cyberAchadosCache = [];
let cyberWikiCache = { noticias_mundo_cyber: { itens: [] }, publicados_internos: [], guias_referencia: [] };
let cyberCenariosCache = [];
let cyberCenarioSelecionadoId = '';
let cyberAutomacoesCache = [];
let govKeyEquipeCache = [];
let cyberBotsDockMinimizado = false;

const CYBER_BOTS_DEF = [
  {
    id: 'bot_net',
    tab: 'auditoria',
    nome: 'Byte-Scanner',
    pacote: 'SCAN',
    cor: '#7C3AED',
    status: 'Auditando domínios Web/TLS e portas LAN',
  },
  {
    id: 'bot_search',
    tab: 'pesquisa',
    nome: 'Search-Bot',
    pacote: 'OSINT',
    cor: '#06B6D4',
    status: 'Pesquisa Google API com operadores web',
  },
  {
    id: 'bot_lab',
    tab: 'laboratorio',
    nome: 'Purple-Bot',
    pacote: 'LAB',
    cor: '#D946EF',
    status: 'Simulador didático Ataque × Mitigação',
  },
  {
    id: 'bot_auto',
    tab: 'automacoes',
    nome: 'Auto-Shield',
    pacote: 'AUTO',
    cor: '#0EA5E9',
    status: 'Caça automática de falhas e proteção',
  },
  {
    id: 'bot_vuln',
    tab: 'achados',
    nome: 'Patch-Bot',
    pacote: 'VULN',
    cor: '#EC4899',
    status: 'Transportando fila de vulnerabilidades',
  },
  {
    id: 'bot_cis',
    tab: 'checklists',
    nome: 'Guard-CIS',
    pacote: 'CIS',
    cor: '#10B981',
    status: 'Validando pacotes CIS v8, NIST e LGPD',
  },
  {
    id: 'bot_kb',
    tab: 'conhecimento',
    nome: 'Wiki-Core',
    pacote: 'NEWS',
    cor: '#6366F1',
    status: 'Notícias reais cyber + playbooks internos',
  },
  {
    id: 'bot_gov',
    tab: 'governanca',
    nome: 'Gov-Key',
    pacote: 'WHO',
    cor: '#F59E0B',
    status: 'Controlando quem pode executar tarefas',
  },
];

function renderizarCyberBotsDock(escaneando = false) {
  const dock = document.getElementById('cyberBotsTrack');
  const body = document.getElementById('cyberBotsBody');
  const btnMin = document.getElementById('btnMinimizarCyberBots');
  if (!dock || !body) return;

  dock.classList.toggle('scanning', escaneando);
  body.classList.toggle('hidden', cyberBotsDockMinimizado);
  if (btnMin) {
    btnMin.textContent = cyberBotsDockMinimizado ? 'Expandir Mini Seres' : 'Minimizar';
  }

  const isAdmin = sessaoAtual?.user?.role === 'admin';
  const bots = isAdmin ? CYBER_BOTS_DEF : CYBER_BOTS_DEF.filter(b => b.tab !== 'governanca');

  body.innerHTML = bots.map(bot => {
    const ativo = cyberSubTabAtual === bot.tab;
    return `
      <button type="button" onclick="alternarCyberTab('${bot.tab}')" title="${escapeHtml(bot.status)}"
        class="cyber-bot-card flex items-center gap-2 px-2.5 py-2 rounded-xl border text-left transition-all ${ativo ? 'bg-violet-600 text-white border-violet-500 shadow-lg shadow-violet-600/25' : 'bg-white/95 dark:bg-[#141024]/95 text-slate-800 dark:text-white border-violet-200 dark:border-violet-800 hover:border-violet-400'}">
        <svg class="cyber-bot-svg w-8 h-8 shrink-0" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
          <rect class="cyber-packet" x="27" y="4" width="17" height="11" rx="3" fill="${bot.cor}" stroke="#FFFFFF" stroke-width="1.5"/>
          <text x="35.5" y="11.5" text-anchor="middle" font-size="5" font-weight="bold" fill="#FFFFFF">${bot.pacote}</text>
          <rect x="9" y="17" width="20" height="17" rx="5" fill="${ativo ? '#FFFFFF' : '#2E1065'}" stroke="${bot.cor}" stroke-width="2"/>
          <circle cx="15.5" cy="25" r="2.2" fill="${ativo ? bot.cor : '#C4B5FD'}"/>
          <circle cx="22.5" cy="25" r="2.2" fill="${ativo ? bot.cor : '#C4B5FD'}"/>
          <path d="M19 12V17" stroke="${bot.cor}" stroke-width="2" stroke-linecap="round"/>
          <circle cx="19" cy="10" r="2.5" fill="${bot.cor}"/>
          <path d="M28 21L33 15" stroke="${bot.cor}" stroke-width="2.2" stroke-linecap="round"/>
          <rect x="12" y="35" width="4" height="6" rx="1.5" fill="${bot.cor}"/>
          <rect x="22" y="35" width="4" height="6" rx="1.5" fill="${bot.cor}"/>
        </svg>
        <div class="min-w-0">
          <div class="text-[11px] font-extrabold truncate">${escapeHtml(bot.nome)}</div>
          <div class="text-[10px] ${ativo ? 'text-violet-100' : 'text-slate-500 dark:text-violet-300/80'} truncate">${escapeHtml(bot.status)}</div>
        </div>
      </button>
    `;
  }).join('');
}

function alternarMinimizarCyberBots() {
  cyberBotsDockMinimizado = !cyberBotsDockMinimizado;
  renderizarCyberBotsDock(false);
}

// ==============================================================================
// SETOR AUTOMAÇÃO (CFTV, INFRAESTRUTURA, IOT & ALARMES)
// ==============================================================================

function alternarAutomacaoPilar(pilar) {
  automacaoPilarAtual = pilar;
  const mapa = {
    todas: 'btnAutTabTodas',
    cameras: 'btnAutTabCameras',
    infraestrutura: 'btnAutTabInfra',
    iot: 'btnAutTabIot',
    alarmes: 'btnAutTabAlarmes',
  };
  const act = 'px-3 py-1.5 text-xs font-bold rounded-lg bg-violet-600 text-white';
  const inact = 'px-3 py-1.5 text-xs font-semibold rounded-lg text-violet-800 dark:text-violet-200';
  Object.entries(mapa).forEach(([k, id]) => {
    const el = document.getElementById(id);
    if (typeof aplicarEstadoAbaBotao === 'function') {
      aplicarEstadoAbaBotao(el, k === pilar, act, inact);
    } else if (el) {
      el.className = k === pilar ? act : inact;
    }
  });
  if (pilar !== 'todas' && document.getElementById('aut_pilar')) {
    document.getElementById('aut_pilar').value = pilar;
  }
  renderizarTabelaAutomacao();
}

async function carregarPainelAutomacao() {
  if (!temPermissao('ver_automacao') && !temPermissao('ver_dashboard_automacao')) return;
  const res = await apiFetch('/automacao/ativos');
  if (!res.ok) return;
  const data = await res.json();
  const r = data.resumo || {};
  automacaoAtivosCache = Array.isArray(data.ativos) ? data.ativos : [];

  const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  setTxt('kpiAutTotal', r.total_ativos ?? 0);
  setTxt('kpiAutTaxa', `${r.taxa_conformidade_percent ?? 100}%`);
  setTxt('kpiAutAlertas', r.alertas ?? 0);
  setTxt('kpiAutCriticos', r.criticos ?? 0);

  renderizarTabelaAutomacao();
}

function renderizarTabelaAutomacao() {
  const tbody = document.getElementById('tabelaAutomacaoAtivos');
  if (!tbody) return;
  const busca = (document.getElementById('aut_busca')?.value || '').trim().toLowerCase();
  const podeGerir = temPermissao('gerenciar_automacao');

  const filtrados = automacaoAtivosCache.filter(a => {
    if (automacaoPilarAtual !== 'todas' && a.pilar !== automacaoPilarAtual) return false;
    if (busca) {
      return [a.nome, a.subtipo, a.localizacao, a.ip_mac, a.vlan, a.fabricante_modelo]
        .some(v => String(v || '').toLowerCase().includes(busca));
    }
    return true;
  });

  if (filtrados.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="p-4 text-center text-slate-400">Nenhum dispositivo ou item auditado encontrado neste pilar.</td></tr>';
    return;
  }

  const pilaresLabels = {
    cameras: '📷 Câmeras / CFTV',
    infraestrutura: '🏗️ Infraestrutura',
    iot: '🌐 IoT / Sensor',
    alarmes: '🚨 Alarme / Acesso',
  };

  tbody.innerHTML = filtrados.map(a => {
    const chk = a.checks || {};
    const pts = Object.values(chk).filter(Boolean).length;
    const badgeCls = a.status_auditoria === 'Conforme'
      ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
      : (a.status_auditoria === 'Crítico'
        ? 'bg-rose-100 text-rose-700 border-rose-300'
        : 'bg-amber-50 text-amber-800 border-amber-200');
    return `
      <tr>
        <td class="p-3 text-[11px] font-bold text-violet-700 dark:text-violet-300">${escapeHtml(pilaresLabels[a.pilar] || a.pilar)}</td>
        <td class="p-3">
          <div class="font-bold text-slate-900 dark:text-white">${escapeHtml(a.nome)}</div>
          <div class="text-[10px] text-slate-400">${escapeHtml(a.fabricante_modelo || '-')} • ${escapeHtml(a.localizacao || '-')}</div>
        </td>
        <td class="p-3 font-mono text-[11px] text-slate-700 dark:text-violet-200">${escapeHtml(a.ip_mac || '---')}<div class="text-[10px] text-slate-400">${escapeHtml(a.vlan ? `VLAN ${a.vlan}` : '')}</div></td>
        <td class="p-3 text-[11px] text-slate-600 dark:text-violet-200">${pts}/5 itens OK<div class="text-[10px] text-slate-400">${escapeHtml(a.firmware || '')}</div></td>
        <td class="p-3"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${badgeCls}">${escapeHtml(a.status_auditoria)}</span></td>
        <td class="p-3 text-right space-x-1">
          ${podeGerir ? `
            <button onclick="revalidarAtivoAutomacao('${escapeHtml(a.id)}')" class="px-2 py-1 rounded-lg bg-emerald-50 text-emerald-700 text-[10px] font-bold" title="Marcar tudo Conforme">✓ Conforme</button>
            <button onclick="excluirAtivoAutomacao('${escapeHtml(a.id)}')" class="px-2 py-1 rounded-lg bg-rose-50 text-rose-600 text-[10px] font-semibold">✕</button>
          ` : ''}
        </td>
      </tr>
    `;
  }).join('');
}

async function criarAtivoAutomacao(event) {
  event.preventDefault();
  const payload = {
    pilar: document.getElementById('aut_pilar').value,
    nome: document.getElementById('aut_nome').value.trim(),
    subtipo: document.getElementById('aut_subtipo').value.trim(),
    localizacao: document.getElementById('aut_loc').value.trim(),
    ip_mac: document.getElementById('aut_ip_mac').value.trim(),
    vlan: document.getElementById('aut_vlan').value.trim(),
    fabricante_modelo: document.getElementById('aut_modelo').value.trim(),
    firmware: document.getElementById('aut_firmware').value.trim(),
    senha_padrao_alterada: document.getElementById('aut_chk_senha').checked,
    firmware_atualizado: document.getElementById('aut_chk_fw').checked,
    rede_segmentada: document.getElementById('aut_chk_vlan').checked,
    energia_backup_ok: document.getElementById('aut_chk_energia').checked,
    monitoramento_ativo: document.getElementById('aut_chk_mon').checked,
    observacoes: document.getElementById('aut_obs').value.trim(),
  };

  const res = await apiFetch('/automacao/ativos', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao registrar auditoria de automação.'), 'erro');
    return;
  }
  event.target.reset();
  if (automacaoPilarAtual !== 'todas') {
    document.getElementById('aut_pilar').value = automacaoPilarAtual;
  }
  mostrarToast('Ativo de automação auditado e salvo!', 'sucesso');
  await carregarPainelAutomacao();
}

async function revalidarAtivoAutomacao(itemId) {
  const res = await apiFetch(`/automacao/ativos/${encodeURIComponent(itemId)}`, {
    method: 'PATCH',
    body: JSON.stringify({
      senha_padrao_alterada: true,
      firmware_atualizado: true,
      rede_segmentada: true,
      energia_backup_ok: true,
      monitoramento_ativo: true,
      status_auditoria: 'Conforme',
    }),
  });
  if (res.ok) {
    mostrarToast('Ativo marcado como Conforme!', 'sucesso');
    await carregarPainelAutomacao();
  }
}

async function excluirAtivoAutomacao(itemId) {
  const res = await apiFetch(`/automacao/ativos/${encodeURIComponent(itemId)}`, { method: 'DELETE' });
  if (res.ok) await carregarPainelAutomacao();
}

function baixarRelatorioAutomacaoPdf() {
  abrirPdfAutenticado('/automacao/relatorio/pdf', 'Erro ao gerar relatório PDF de Automação.');
}

// ==============================================================================
// SETOR CIBERSEGURANÇA (BYTE-SCANNER, LAB DIDÁTICO, AUTOMAÇÕES, WIKI & GOV-KEY)
// ==============================================================================

const CYBER_ALL_TABS = ['auditoria', 'pesquisa', 'laboratorio', 'automacoes', 'achados', 'checklists', 'conhecimento', 'governanca'];

function alternarCyberTab(tab) {
  const isAdmin = sessaoAtual?.user?.role === 'admin';
  if (tab === 'governanca' && !isAdmin) tab = 'auditoria';
  cyberSubTabAtual = tab;

  const act = 'px-2.5 py-1.5 text-xs font-bold rounded-lg bg-violet-600 text-white';
  const inact = 'px-2.5 py-1.5 text-xs font-semibold rounded-lg text-violet-800 dark:text-violet-200';

  CYBER_ALL_TABS.forEach(key => {
    const el = document.getElementById(`cyberTab_${key}`);
    if (el) el.classList.toggle('hidden', key !== tab || (key === 'governanca' && !isAdmin));
    const btn = document.getElementById(`btnCyberTab_${key}`);
    if (btn && key === 'governanca') {
      btn.classList.toggle('hidden', !isAdmin);
    }
    if (typeof aplicarEstadoAbaBotao === 'function') {
      aplicarEstadoAbaBotao(btn, key === tab, act, inact);
    } else if (btn) {
      const oculto = btn.classList.contains('hidden');
      btn.className = key === tab ? act : inact;
      if (oculto) btn.classList.add('hidden');
    }
  });
  renderizarCyberBotsDock(false);
  if (tab === 'pesquisa') {
    carregarSearchBotConfig();
  }
}

function alternarCampoPortasByteScanner() {
  const tipo = document.getElementById('cyb_aud_tipo')?.value || 'protocolos_pacotes';
  const box = document.getElementById('grupoPortasCustomCyber');
  if (box) box.classList.toggle('hidden', tipo === 'web_tls');
}

function autoAjustarModoByteScanner(valor) {
  const sel = document.getElementById('cyb_aud_tipo');
  if (!sel) return;
  if (sel.value === 'protocolos_pacotes') {
    alternarCampoPortasByteScanner();
    return;
  }
  const txt = String(valor || '').trim().toLowerCase();
  if (!txt) return;
  const pareceIpOuCidr = /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(txt);
  if (pareceIpOuCidr) {
    sel.value = 'rede_privada';
  } else if (txt.startsWith('http://') || txt.startsWith('https://') || /[a-z]/i.test(txt)) {
    sel.value = 'web_tls';
  }
  alternarCampoPortasByteScanner();
}

async function carregarPainelCyber() {
  if (!temPermissao('ver_ciberseguranca') && !temPermissao('ver_dashboard_cyber')) return;
  renderizarCyberBotsDock(false);
  alternarCyberTab(cyberSubTabAtual);

  const tarefas = [carregarResumoCyber()];
  if (temPermissao('ver_ciberseguranca')) {
    tarefas.push(
      carregarAchadosCyber(),
      carregarChecklistCyber(),
      carregarConhecimentoCyber(false),
      carregarLaboratorioCyber(),
      carregarAutomacoesCyber()
    );
  }
  if (sessaoAtual?.user?.role === 'admin') {
    tarefas.push(carregarOpcoesEquipeGovKey());
  }
  await Promise.all(tarefas);
}

async function carregarResumoCyber() {
  const res = await apiFetch('/cyber/resumo');
  if (!res.ok) return;
  const d = await res.json();
  const gov = d.governanca || {};

  const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  setTxt('kpiCybMaturidade', `${d.maturidade_percent ?? 0}%`);
  setTxt('kpiCybAbertos', d.achados_abertos ?? 0);
  setTxt('kpiCybCriticos', `${d.achados_criticos ?? 0} críticos`);
  setTxt('kpiCybAuditorias', `${d.total_auditorias ?? 0} / ${d.total_automacoes ?? 0} auto`);

  const qtdUsers = (gov.usuarios_autorizados || []).length;
  const govBadge = document.getElementById('kpiCybGovBadge');
  if (govBadge) {
    if (gov.permitir_auditoria_rede) {
      govBadge.textContent = qtdUsers > 0
        ? `🟢 Ativo (${qtdUsers} operador${qtdUsers > 1 ? 'es' : ''})`
        : '🟢 Autorizada pelo Gestor';
      govBadge.className = 'text-xs font-extrabold text-emerald-600 dark:text-emerald-400 mt-1.5';
    } else {
      govBadge.textContent = '🔒 Bloqueada (Aguarda Gestor)';
      govBadge.className = 'text-xs font-extrabold text-amber-600 dark:text-amber-400 mt-1.5';
    }
  }

  // Preenche seção Gov-Key
  const chkGov = document.getElementById('gov_permitir_auditoria');
  const txtEscopo = document.getElementById('gov_escopo');
  const txtObs = document.getElementById('gov_termo');
  const infoGov = document.getElementById('gov_info_auditoria');
  if (chkGov) chkGov.checked = Boolean(gov.permitir_auditoria_rede);
  if (txtEscopo) txtEscopo.value = (gov.escopo_autorizado || []).join('\n');
  if (txtObs) txtObs.value = gov.observacao_termo || '';
  if (infoGov) {
    infoGov.textContent = gov.permitir_auditoria_rede
      ? `Autorizado por ${gov.autorizado_por || 'Gestor'} (${formatarDataBR(gov.autorizado_em)}). Operadores liberados: ${qtdUsers > 0 ? qtdUsers + ' colaborador(es) selecionado(s)' : 'Equipe com permissão de auditoria'}.`
      : 'As tarefas ativas de auditoria estão pausadas. Marque a autorização abaixo e escolha quem pode realizar as tarefas.';
  }
  renderizarCheckboxesGovKey(gov);

  // Lista de auditorias recentes
  const listaAud = document.getElementById('listaAuditoriasCyber');
  const auds = Array.isArray(d.ultimas_auditorias) ? d.ultimas_auditorias : [];
  window.cyberAuditoriasCache = auds;
  if (listaAud) {
    listaAud.innerHTML = auds.length === 0
      ? '<p class="text-slate-400">Nenhuma auditoria executada ou importada ainda.</p>'
      : auds.map((a, idx) => `
        <div class="p-3 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/80 dark:border-violet-800/70 flex flex-wrap justify-between items-center gap-2">
          <div>
            <div class="font-bold text-slate-900 dark:text-white">${escapeHtml(a.alvo)} <span class="text-[10px] font-semibold text-violet-600">(${escapeHtml(a.tipo)})</span></div>
            <div class="text-[11px] text-slate-500 dark:text-violet-300/80">Hosts: ${a.hosts_ativos} • Portas/Itens: ${a.portas_expostas} • Achados: ${a.achados_count} • Por ${escapeHtml(a.executado_por)}</div>
          </div>
          <div class="flex items-center gap-1.5 flex-wrap">
            <span class="px-2.5 py-1 rounded-full text-xs font-extrabold ${a.score >= 80 ? 'bg-emerald-100 text-emerald-800' : (a.score >= 50 ? 'bg-amber-100 text-amber-800' : 'bg-rose-100 text-rose-800')}">Score ${a.score}/100</span>
            <button type="button" onclick="abrirDetalheAuditoriaCyber(${idx})" class="px-2.5 py-1 rounded-lg bg-violet-600 hover:bg-violet-700 text-white text-[11px] font-bold transition-all">🔎 Ver Tudo</button>
            <button type="button" onclick="baixarDocumentoAuditoriaCyber('${escapeHtml(a.id)}', 'txt')" class="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-bold transition-all">📄 Baixar Doc (.txt)</button>
          </div>
        </div>
      `).join('');
  }
}

async function carregarOpcoesEquipeGovKey() {
  if (sessaoAtual?.user?.role !== 'admin') return;
  const res = await apiFetch('/cyber/equipe-opcoes');
  if (!res.ok) return;
  govKeyEquipeCache = await res.json();
  const gov = sessaoAtual?.tenant?.cyber_governanca || {};
  renderizarCheckboxesGovKey(gov);
}

function renderizarCheckboxesGovKey(gov = {}) {
  const box = document.getElementById('listaOperadoresGovKey');
  if (!box) return;
  if (!govKeyEquipeCache.length) {
    box.innerHTML = '<p class="text-slate-400 col-span-2">Carregando colaboradores ativos da empresa...</p>';
    return;
  }

  const autorizadosSet = new Set((gov.usuarios_autorizados || []).map(u => String(u).toLowerCase()));
  const nuncaConfigurado = !gov.restringir_usuarios && autorizadosSet.size === 0;

  box.innerHTML = govKeyEquipeCache.map(m => {
    const emailLow = String(m.email || '').toLowerCase();
    const uidLow = String(m.uid || '').toLowerCase();
    const marcado = nuncaConfigurado
      ? Boolean(m.pode_cyber)
      : (autorizadosSet.has(emailLow) || autorizadosSet.has(uidLow));
    return `
      <label class="flex items-start gap-2.5 p-3 rounded-xl bg-white dark:bg-[#141024] border border-violet-200 dark:border-violet-800 cursor-pointer hover:border-violet-400 transition-all">
        <input type="checkbox" name="gov_operador_chk" value="${escapeHtml(m.email || m.uid)}" data-pode-cyber="${m.pode_cyber ? '1' : '0'}" ${marcado ? 'checked' : ''} class="mt-0.5 rounded text-violet-600">
        <div class="min-w-0 flex-1">
          <div class="font-bold text-slate-900 dark:text-white truncate">${escapeHtml(m.nome)}</div>
          <div class="text-[10px] text-slate-500 dark:text-violet-300/80 truncate">${escapeHtml(m.email)}</div>
          <div class="flex flex-wrap gap-1 mt-1">
            <span class="px-1.5 py-0.5 rounded text-[9px] font-bold ${m.role === 'admin' ? 'bg-violet-600 text-white' : 'bg-violet-100 dark:bg-violet-900/60 text-violet-800 dark:text-violet-200'}">${m.role === 'admin' ? 'Gestor / Admin' : 'Colaborador'}</span>
            ${m.mfa_enabled ? '<span class="px-1.5 py-0.5 rounded text-[9px] font-bold bg-emerald-100 text-emerald-800">2FA Ativo</span>' : '<span class="px-1.5 py-0.5 rounded text-[9px] font-semibold bg-amber-50 text-amber-700">Sem 2FA</span>'}
          </div>
        </div>
      </label>
    `;
  }).join('');
}

function selecionarOperadoresGovKey(modo) {
  document.querySelectorAll('input[name="gov_operador_chk"]').forEach(chk => {
    chk.checked = modo === 'todos' ? true : chk.getAttribute('data-pode-cyber') === '1';
  });
}

async function salvarGovernancaCyber(event) {
  event.preventDefault();
  const permitir = document.getElementById('gov_permitir_auditoria').checked;
  const selecionados = Array.from(document.querySelectorAll('input[name="gov_operador_chk"]:checked'))
    .map(el => el.value.trim())
    .filter(Boolean);
  const escopo = (document.getElementById('gov_escopo')?.value || '')
    .split(/\r?\n|,/)
    .map(s => s.trim())
    .filter(Boolean);
  const termo = document.getElementById('gov_termo').value.trim();

  const res = await apiFetch('/cyber/governanca', {
    method: 'PUT',
    body: JSON.stringify({
      permitir_auditoria_rede: permitir,
      usuarios_autorizados: selecionados,
      restringir_usuarios: true,
      escopo_autorizado: escopo,
      observacao_termo: termo,
    }),
  });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao salvar Gov-Key.'), 'erro');
    return;
  }
  const data = await res.json();
  sessaoAtual.tenant = data.tenant;
  mostrarToast('Gov-Key atualizado com os operadores autorizados!', 'sucesso');
  await carregarResumoCyber();
}

async function executarAuditoriaCyber(event) {
  event.preventDefault();
  const alvo = document.getElementById('cyb_aud_alvo').value.trim();
  const tipo = document.getElementById('cyb_aud_tipo').value;
  const portasCustom = document.getElementById('cyb_aud_portas')?.value.trim() || '';
  const registrarAchados = document.getElementById('cyb_aud_gerar_achados').checked;
  const btn = document.getElementById('btnExecutarAuditoriaCyber');

  if (btn) btn.disabled = true;
  renderizarCyberBotsDock(true);
  try {
    const res = await apiFetch('/cyber/auditorias/executar', {
      method: 'POST',
      body: JSON.stringify({
        alvo,
        tipo_auditoria: tipo,
        portas_custom: portasCustom,
        registrar_achados: registrarAchados,
      }),
    });
    if (!res.ok) {
      mostrarToast(await extrairErroResposta(res, 'Auditoria bloqueada ou inválida.'), 'erro');
      return;
    }
    const data = await res.json();
    mostrarToast(`Byte-Scanner concluído! Score ${data.auditoria.score}/100 (${data.achados_criados} falha(s) registrada(s)).`, 'sucesso');
    renderizarDetalheAuditoriaCyber(data.auditoria);
    await Promise.all([carregarResumoCyber(), carregarAchadosCyber()]);
  } catch (e) {
    mostrarToast('Falha ao executar auditoria defensiva.', 'erro');
  } finally {
    if (btn) btn.disabled = false;
    renderizarCyberBotsDock(false);
  }
}

let ultimaAuditoriaDetalhadaCyber = null;
let cyberPacotesInspecionadosCache = [];
let cyberPacoteSelecionadoIdx = -1;
let cyberPacoteSubAba = 'conteudo';

function abrirDetalheAuditoriaCyber(idx) {
  const lista = Array.isArray(window.cyberAuditoriasCache) ? window.cyberAuditoriasCache : [];
  if (lista[idx]) {
    renderizarDetalheAuditoriaCyber(lista[idx]);
  }
}

function fecharDetalheAuditoriaCyber() {
  document.getElementById('painelDetalheAuditoriaCyber')?.classList.add('hidden');
}

function selecionarPacoteRoboCyber(idx) {
  cyberPacoteSelecionadoIdx = idx;
  cyberPacoteSubAba = 'conteudo';
  renderizarEsteiraRobosPacotes();
  renderizarAbaConteudoPacoteCyber();
}

function alternarSubAbaPacoteCyber(aba) {
  cyberPacoteSubAba = aba;
  renderizarAbaConteudoPacoteCyber();
}

function fecharAbaConteudoPacoteCyber() {
  cyberPacoteSelecionadoIdx = -1;
  renderizarEsteiraRobosPacotes();
  const box = document.getElementById('abaConteudoPacoteCyber');
  if (box) box.classList.add('hidden');
}

function renderizarEsteiraRobosPacotes() {
  const box = document.getElementById('esteiraRobosPacotesCyber');
  if (!box) return;
  if (!cyberPacotesInspecionadosCache.length) {
    box.innerHTML = '<p class="text-[11px] text-slate-500 dark:text-violet-300/80">Nenhum pacote/porta aberta encontrada para exibir na esteira.</p>';
    return;
  }

  box.innerHTML = cyberPacotesInspecionadosCache.map((pk, idx) => {
    const ativo = idx === cyberPacoteSelecionadoIdx;
    const cripto = Boolean(pk.criptografado);
    const corBot = cripto ? '#10B981' : '#F43F5E';
    const labelPacote = cripto ? 'TLS' : 'OPEN';
    const cardCls = ativo
      ? (cripto
        ? 'bg-emerald-600 text-white border-emerald-500 shadow-lg shadow-emerald-600/25 scale-[1.01]'
        : 'bg-rose-600 text-white border-rose-500 shadow-lg shadow-rose-600/25 scale-[1.01]')
      : (cripto
        ? 'bg-emerald-50/70 dark:bg-emerald-950/25 text-slate-900 dark:text-white border-emerald-200 dark:border-emerald-800 hover:border-emerald-400'
        : 'bg-rose-50/80 dark:bg-rose-950/25 text-slate-900 dark:text-white border-rose-300 dark:border-rose-800 hover:border-rose-500');

    return `
      <button type="button" onclick="selecionarPacoteRoboCyber(${idx})"
        class="cyber-bot-card flex items-center gap-2.5 p-2.5 rounded-xl border text-left transition-all ${cardCls}">
        <svg class="cyber-bot-svg w-10 h-10 shrink-0" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
          <rect class="cyber-packet" x="26" y="3" width="19" height="12" rx="3" fill="${corBot}" stroke="#FFFFFF" stroke-width="1.5"/>
          <text x="35.5" y="11" text-anchor="middle" font-size="5" font-weight="bold" fill="#FFFFFF">${labelPacote}</text>
          <rect x="8" y="17" width="20" height="17" rx="5" fill="${ativo ? '#FFFFFF' : '#2E1065'}" stroke="${corBot}" stroke-width="2"/>
          <circle cx="14.5" cy="25" r="2.2" fill="${ativo ? corBot : '#C4B5FD'}"/>
          <circle cx="21.5" cy="25" r="2.2" fill="${ativo ? corBot : '#C4B5FD'}"/>
          <path d="M18 12V17" stroke="${corBot}" stroke-width="2" stroke-linecap="round"/>
          <circle cx="18" cy="10" r="2.5" fill="${corBot}"/>
          <path d="M27 21L33 15" stroke="${corBot}" stroke-width="2.2" stroke-linecap="round"/>
          <rect x="11" y="35" width="4" height="6" rx="1.5" fill="${corBot}"/>
          <rect x="21" y="35" width="4" height="6" rx="1.5" fill="${corBot}"/>
        </svg>
        <div class="min-w-0 flex-1">
          <div class="flex items-center justify-between gap-1">
            <span class="font-mono font-extrabold text-[11px] truncate">:${escapeHtml(String(pk.porta))}/${escapeHtml(pk.transporte || 'TCP')}</span>
            <span class="px-1.5 py-0.5 rounded text-[9px] font-extrabold ${ativo ? 'bg-white/20 text-white' : (cripto ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-700')}">
              ${cripto ? '🔒 Cripto' : '🔓 Claro'}
            </span>
          </div>
          <div class="text-[11px] font-bold truncate">${escapeHtml(pk.servico || pk.protocolo_detectado || 'Serviço')}</div>
          <div class="text-[9.5px] ${ativo ? 'text-white/90' : 'text-slate-500 dark:text-violet-300/80'} truncate">
            ${escapeHtml(pk.host_ip || '')} • ${escapeHtml(String(pk.bytes_recebidos ?? 0))}B • ${escapeHtml(String(pk.latencia_ms ?? 0))}ms
          </div>
        </div>
      </button>
    `;
  }).join('');
}

function renderizarAbaConteudoPacoteCyber() {
  const box = document.getElementById('abaConteudoPacoteCyber');
  if (!box) return;
  const pk = cyberPacotesInspecionadosCache[cyberPacoteSelecionadoIdx];
  if (!pk) {
    box.classList.add('hidden');
    return;
  }

  const cripto = Boolean(pk.criptografado);
  const tabBtn = (id, label) => {
    const on = cyberPacoteSubAba === id;
    return `<button type="button" onclick="alternarSubAbaPacoteCyber('${id}')" class="px-2.5 py-1 rounded-lg text-[10px] font-extrabold transition-all ${on ? 'bg-violet-600 text-white shadow-sm' : 'bg-white dark:bg-[#141024] text-slate-600 dark:text-violet-200 border border-violet-200 dark:border-violet-800'}">${label}</button>`;
  };

  let corpoAba = '';
  if (cyberPacoteSubAba === 'hex') {
    corpoAba = `
      <div class="space-y-1.5">
        <div class="text-[10px] font-bold uppercase text-slate-500 dark:text-violet-300">Primeiros bytes recebidos em Hexadecimal (${pk.bytes_recebidos ?? 0} bytes totais)</div>
        <pre class="whitespace-pre-wrap break-all font-mono text-[10.5px] p-3 rounded-xl bg-slate-900 text-amber-300 max-h-52 overflow-y-auto">${escapeHtml(pk.pacote_hex || 'Nenhum byte retornado pelo serviço nesta porta.')}</pre>
      </div>
    `;
  } else if (cyberPacoteSubAba === 'seguranca') {
    corpoAba = `
      <div class="grid sm:grid-cols-2 gap-2.5 text-[11px]">
        <div class="p-3 rounded-xl bg-white dark:bg-[#141024] border border-violet-200/70 dark:border-violet-800">
          <div class="text-[10px] font-bold uppercase text-slate-400">Status de Criptografia</div>
          <div class="font-extrabold mt-0.5 ${cripto ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'}">${cripto ? '🔒 ' : '🔓 '}${escapeHtml(pk.status_criptografia || (cripto ? 'Criptografado' : 'Texto Claro'))}</div>
          ${pk.tls_resumo ? `<div class="text-[10px] font-mono text-slate-500 mt-1">${escapeHtml(pk.tls_resumo)}</div>` : ''}
        </div>
        <div class="p-3 rounded-xl bg-white dark:bg-[#141024] border border-violet-200/70 dark:border-violet-800">
          <div class="text-[10px] font-bold uppercase text-slate-400">Severidade &amp; Mitigação</div>
          <div class="font-bold text-slate-900 dark:text-white mt-0.5">${escapeHtml(pk.severidade || 'Informativa')}</div>
          <p class="text-[10.5px] text-slate-600 dark:text-violet-200 mt-1">${escapeHtml(pk.recomendacao || 'Manter porta restrita apenas a redes autorizadas.')}</p>
        </div>
      </div>
    `;
  } else {
    corpoAba = `
      <div class="p-2.5 rounded-xl border text-[11px] font-semibold ${cripto ? 'bg-emerald-50/90 dark:bg-emerald-950/30 border-emerald-300 dark:border-emerald-800 text-emerald-800 dark:text-emerald-200' : 'bg-rose-50/90 dark:bg-rose-950/30 border-rose-300 dark:border-rose-800 text-rose-800 dark:text-rose-200'}">
        ${cripto
          ? `🔒 Tráfego CRIPTOGRAFADO (${escapeHtml(pk.tls_resumo || pk.protocolo_detectado || 'TLS/SSH')}). O conteúdo abaixo refere-se apenas ao cabeçalho/handshake da nossa própria conexão autorizada.`
          : `🔓 ATENÇÃO: Protocolo em TEXTO CLARO (sem criptografia)! Qualquer equipamento na mesma rota/rede consegue visualizar este conteúdo trafegando.`}
      </div>
      <div class="space-y-1">
        <div class="text-[10px] font-bold uppercase text-slate-500 dark:text-violet-300">Conteúdo Capturado na Porta ${escapeHtml(String(pk.porta))}/${escapeHtml(pk.transporte || 'TCP')} (${escapeHtml(pk.protocolo_detectado || pk.servico || '-')})</div>
        <pre class="whitespace-pre-wrap break-all font-mono text-[10.5px] p-3 rounded-xl bg-slate-900 text-emerald-300 max-h-56 overflow-y-auto">${escapeHtml(pk.pacote_texto || pk.banner || 'A porta respondeu ao handshake TCP, mas não enviou banner textual espontâneo.')}</pre>
      </div>
    `;
  }

  box.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-violet-200/70 dark:border-violet-800 pb-2.5">
      <div>
        <div class="font-extrabold text-xs text-slate-900 dark:text-white">
          🤖 Pacote Entregue pelo Robô — ${escapeHtml(pk.host_ip || '')}:${escapeHtml(String(pk.porta))} (${escapeHtml(pk.servico || pk.protocolo_detectado || '-')})
        </div>
        <div class="text-[10px] text-slate-500 dark:text-violet-300">
          ${cripto ? '🔒 Criptografado' : '🔓 Sem Criptografia'} • Protocolo: <b>${escapeHtml(pk.protocolo_detectado || '-')}</b> • Latência: ${escapeHtml(String(pk.latencia_ms ?? 0))} ms • ${escapeHtml(String(pk.bytes_recebidos ?? 0))} byte(s)
        </div>
      </div>
      <div class="flex items-center gap-1.5 flex-wrap">
        ${tabBtn('conteudo', '📄 Conteúdo')}
        ${tabBtn('hex', '🔢 HEX')}
        ${tabBtn('seguranca', '🛡️ Segurança')}
        <button type="button" onclick="fecharAbaConteudoPacoteCyber()" class="px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 text-[10px] font-bold">✕</button>
      </div>
    </div>
    <div class="space-y-2.5">${corpoAba}</div>
  `;
  box.classList.remove('hidden');
}

function renderizarDetalheAuditoriaCyber(a) {
  const box = document.getElementById('painelDetalheAuditoriaCyber');
  if (!box || !a) return;
  ultimaAuditoriaDetalhadaCyber = a;
  const det = a.detalhes || {};
  const achados = Array.isArray(a.achados) ? a.achados : (Array.isArray(det.achados) ? det.achados : []);

  const corSev = (sev) => sev === 'Crítica'
    ? 'bg-rose-100 text-rose-800 border-rose-300'
    : (sev === 'Alta'
      ? 'bg-orange-100 text-orange-800 border-orange-300'
      : (sev === 'Média' ? 'bg-amber-100 text-amber-800 border-amber-300' : 'bg-sky-100 text-sky-800 border-sky-300'));

  let corpoHtml = '';

  if (a.tipo === 'web_tls') {
    const tls = det.tls || {};
    const hdrs = det.headers || {};
    const todosHdrs = det.todos_headers || {};
    const ips = Array.isArray(det.ips_resolvidos) && det.ips_resolvidos.length > 0 ? det.ips_resolvidos.join(', ') : '---';
    const sans = Array.isArray(tls.sans) && tls.sans.length > 0 ? tls.sans.join(', ') : '---';

    const hdrRows = Object.entries(hdrs).map(([k, v]) => {
      const ok = v && v !== 'Ausente';
      return `
        <tr class="border-b border-violet-100 dark:border-violet-900/50">
          <td class="p-2 font-mono font-semibold text-slate-800 dark:text-violet-100">${escapeHtml(k)}</td>
          <td class="p-2"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${ok ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'}">${ok ? '✅ Presente' : '❌ Ausente'}</span></td>
          <td class="p-2 font-mono text-[10px] text-slate-600 dark:text-violet-300 break-all">${escapeHtml(String(v || 'Ausente'))}</td>
        </tr>
      `;
    }).join('');

    const todosHdrRows = Object.entries(todosHdrs).map(([k, v]) =>
      `<div class="text-[10px] font-mono break-all"><span class="font-bold text-violet-700 dark:text-violet-300">${escapeHtml(k)}:</span> ${escapeHtml(String(v))}</div>`
    ).join('');

    corpoHtml = `
      <div class="grid sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800/70">
          <span class="text-[10px] font-bold text-slate-400 uppercase block">IPs Resolvidos (DNS)</span>
          <span class="font-mono font-bold text-slate-800 dark:text-white">${escapeHtml(ips)}</span>
        </div>
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800/70">
          <span class="text-[10px] font-bold text-slate-400 uppercase block">HTTP Status &amp; Latência</span>
          <span class="font-bold text-slate-800 dark:text-white">${escapeHtml(String(det.http_status || det.http_erro || '---'))}${det.tempo_resposta_ms ? ` (${det.tempo_resposta_ms} ms)` : ''}</span>
        </div>
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800/70">
          <span class="text-[10px] font-bold text-slate-400 uppercase block">Servidor / Tecnologia</span>
          <span class="font-bold text-slate-800 dark:text-white">${escapeHtml([det.servidor, det.x_powered_by].filter(Boolean).join(' • ') || 'Oculto (boa prática)')}</span>
        </div>
      </div>

      <div class="p-3.5 rounded-xl bg-violet-50/50 dark:bg-[#1C1633] border border-violet-200/80 dark:border-violet-800/70 space-y-2">
        <div class="font-extrabold text-violet-900 dark:text-violet-200">🔐 Certificado SSL/TLS</div>
        ${tls.erro ? `<p class="text-rose-600 font-bold">Erro TLS: ${escapeHtml(tls.erro)}</p>` : `
          <div class="grid sm:grid-cols-2 gap-2 text-[11px]">
            <div><b>Protocolo / Cifra:</b> ${escapeHtml(tls.versao || '---')} ${tls.cifra ? `(${escapeHtml(tls.cifra)}${tls.bits ? ` ${tls.bits} bits` : ''})` : ''}</div>
            <div><b>Titular (CN):</b> ${escapeHtml(tls.titular_cn || '---')}</div>
            <div><b>Emissor:</b> ${escapeHtml(tls.emissor || '---')}</div>
            <div><b>Validade:</b> ${escapeHtml(tls.valido_ate || '---')} ${tls.dias_para_expirar !== undefined ? `<b>(${tls.dias_para_expirar} dias restantes)</b>` : ''}</div>
            <div class="sm:col-span-2"><b>Domínios cobertos (SANs):</b> <span class="font-mono text-[10px]">${escapeHtml(sans)}</span></div>
          </div>
        `}
      </div>

      <div class="space-y-2">
        <div class="font-extrabold text-slate-900 dark:text-white">🛡️ Headers de Segurança OWASP</div>
        <div class="overflow-x-auto rounded-xl border border-violet-200 dark:border-violet-800">
          <table class="w-full text-left text-[11px] border-collapse">
            <thead class="bg-violet-50 dark:bg-[#1C1633] text-violet-900 dark:text-violet-200 font-bold">
              <tr><th class="p-2">Header</th><th class="p-2">Status</th><th class="p-2">Valor Detectado</th></tr>
            </thead>
            <tbody>${hdrRows || '<tr><td colspan="3" class="p-2 text-slate-400">Nenhum header coletado.</td></tr>'}</tbody>
          </table>
        </div>
      </div>

      ${todosHdrRows ? `
        <details class="p-3 rounded-xl bg-slate-50 dark:bg-[#0B0816] border border-violet-200/70 dark:border-violet-800/70">
          <summary class="cursor-pointer font-bold text-violet-800 dark:text-violet-300">📑 Ver todos os cabeçalhos HTTP recebidos (${Object.keys(todosHdrs).length})</summary>
          <div class="mt-2 space-y-1 max-h-48 overflow-y-auto custom-scrollbar">${todosHdrRows}</div>
        </details>
      ` : ''}
    `;
  } else {
    const hosts = Array.isArray(det.hosts) ? det.hosts : [];
    const hostsHtml = hosts.length === 0
      ? '<p class="text-slate-500 dark:text-violet-300/80">Nenhum host ativo com portas abertas encontrado na faixa varrida (se o servidor estiver na nuvem, use o Coletor LAN Local abaixo para redes privadas).</p>'
      : hosts.map(h => {
        const portas = Array.isArray(h.portas) ? h.portas : [];
        const pRows = portas.map(p => {
          const pacoteBlock = (p.pacote_texto || p.pacote_hex || p.tls_resumo) ? `
            <tr class="bg-slate-50/90 dark:bg-[#0B0816] border-b border-violet-100 dark:border-violet-900/50">
              <td colspan="5" class="p-2.5 space-y-1.5">
                <div class="flex flex-wrap gap-2 text-[10px] font-bold text-violet-700 dark:text-violet-300">
                  <span>📡 Protocolo: ${escapeHtml(p.protocolo_detectado || p.servico || '-')}</span>
                  <span>📦 Bytes: ${escapeHtml(String(p.bytes_recebidos ?? 0))}</span>
                  ${p.tls_resumo ? `<span>🔐 TLS: ${escapeHtml(p.tls_resumo)}</span>` : ''}
                </div>
                ${p.pacote_texto ? `<pre class="whitespace-pre-wrap break-all font-mono text-[10px] p-2 rounded-lg bg-slate-900 text-emerald-300 max-h-40 overflow-y-auto">${escapeHtml(p.pacote_texto)}</pre>` : ''}
                ${p.pacote_hex ? `<div class="font-mono text-[9.5px] text-slate-500 dark:text-violet-300/70 break-all"><b>HEX:</b> ${escapeHtml(p.pacote_hex)}</div>` : ''}
              </td>
            </tr>
          ` : '';
          return `
            <tr class="border-b border-violet-100 dark:border-violet-900/50">
              <td class="p-2 font-mono font-extrabold text-violet-700 dark:text-violet-300">${escapeHtml(String(p.porta ?? p))}/${escapeHtml(p.transporte || 'TCP')}</td>
              <td class="p-2 font-semibold text-slate-800 dark:text-white">${escapeHtml(p.servico || 'Desconhecido')}</td>
              <td class="p-2"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${corSev(p.severidade || 'Informativa')}">${escapeHtml(p.severidade || 'Info')}</span></td>
              <td class="p-2 font-mono text-[10px] text-slate-600 dark:text-violet-300">${escapeHtml(p.banner || (p.latencia_ms ? `${p.latencia_ms} ms` : '---'))}</td>
              <td class="p-2 text-[10px] text-slate-600 dark:text-violet-200">${escapeHtml(p.recomendacao || '')}</td>
            </tr>
            ${pacoteBlock}
          `;
        }).join('');
        return `
          <div class="p-3.5 rounded-xl bg-violet-50/50 dark:bg-[#1C1633] border border-violet-200 dark:border-violet-800 space-y-2">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="font-extrabold text-slate-900 dark:text-white">
                🖥️ Host: <span class="font-mono text-violet-700 dark:text-violet-300">${escapeHtml(h.ip || 'Host')}</span>
                ${h.hostname ? `<span class="ml-1.5 text-[11px] font-semibold text-slate-500">(${escapeHtml(h.hostname)})</span>` : ''}
              </div>
              <span class="px-2 py-0.5 rounded-full bg-violet-100 dark:bg-violet-900/60 text-violet-800 dark:text-violet-200 text-[10px] font-bold">
                ${portas.length} porta(s) aberta(s)${h.latencia_ms ? ` • ${h.latencia_ms} ms` : ''}
              </span>
            </div>
            <div class="overflow-x-auto rounded-lg border border-violet-200/80 dark:border-violet-800/70 bg-white dark:bg-[#141024]">
              <table class="w-full text-left text-[11px] border-collapse">
                <thead class="bg-violet-50 dark:bg-[#1C1633] text-violet-900 dark:text-violet-200 font-bold">
                  <tr><th class="p-2">Porta</th><th class="p-2">Serviço</th><th class="p-2">Risco</th><th class="p-2">Banner / Latência</th><th class="p-2">Recomendação</th></tr>
                </thead>
                <tbody>${pRows}</tbody>
              </table>
            </div>
          </div>
        `;
      }).join('');

    corpoHtml = `
      <div class="grid grid-cols-3 gap-2.5">
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800/70">
          <span class="text-[10px] font-bold text-slate-400 uppercase block">IPs Verificados</span>
          <span class="text-base font-extrabold text-slate-900 dark:text-white">${escapeHtml(String(det.hosts_verificados ?? a.hosts_ativos ?? 0))}</span>
        </div>
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800/70">
          <span class="text-[10px] font-bold text-slate-400 uppercase block">Hosts Ativos</span>
          <span class="text-base font-extrabold text-violet-700 dark:text-violet-300">${escapeHtml(String(a.hosts_ativos ?? hosts.length))}</span>
        </div>
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800/70">
          <span class="text-[10px] font-bold text-slate-400 uppercase block">Portas Abertas</span>
          <span class="text-base font-extrabold text-rose-600 dark:text-rose-400">${escapeHtml(String(a.portas_expostas ?? 0))}</span>
        </div>
      </div>
      <div class="space-y-3">
        <div class="font-extrabold text-slate-900 dark:text-white">📡 Hosts &amp; Portas Encontradas na Varredura</div>
        ${hostsHtml}
      </div>
    `;
  }

  const dirs = Array.isArray(det.diretorios) ? det.diretorios : [];
  const dirsHtml = dirs.length === 0 ? '' : `
    <div class="space-y-2 pt-2 border-t border-violet-100 dark:border-violet-900/60">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="font-extrabold text-slate-900 dark:text-white">📁 Diretórios &amp; Caminhos Verificados no Domínio (${dirs.length})</div>
        <span class="text-[10px] font-bold text-slate-500 dark:text-violet-300">
          ${dirs.filter(d => d.acessivel).length} acessível(is) • Verificação segura somente-HEAD
        </span>
      </div>
      <div class="overflow-x-auto rounded-xl border border-violet-200 dark:border-violet-800">
        <table class="w-full text-left text-[11px] border-collapse">
          <thead class="bg-violet-50 dark:bg-[#1C1633] text-violet-900 dark:text-violet-200 font-bold">
            <tr><th class="p-2">Caminho</th><th class="p-2">Status HTTP</th><th class="p-2">Risco</th><th class="p-2">Categoria &amp; Recomendação</th></tr>
          </thead>
          <tbody>
            ${dirs.map(d => {
              const stBadge = d.acessivel
                ? (d.risco === 'Crítica' || d.risco === 'Alta' ? 'bg-rose-600 text-white' : 'bg-amber-100 text-amber-800')
                : (d.status_http === 403 || d.status_http === 401 ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-100 text-slate-600');
              return `
                <tr class="border-b border-violet-100 dark:border-violet-900/50">
                  <td class="p-2 font-mono font-bold text-violet-700 dark:text-violet-300">${escapeHtml(d.caminho || '-')}</td>
                  <td class="p-2"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${stBadge}">${escapeHtml(d.situacao || '-')}</span></td>
                  <td class="p-2"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${d.risco === 'OK' ? 'bg-emerald-50 text-emerald-700 border-emerald-200' : corSev(d.risco || 'Informativa')}">${escapeHtml(d.risco || 'OK')}</span></td>
                  <td class="p-2 text-[10px] text-slate-600 dark:text-violet-200"><b>${escapeHtml(d.categoria || '')}</b>${d.acessivel && d.recomendacao ? ` — ${escapeHtml(d.recomendacao)}` : ''}</td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
    </div>
  `;

  // Monta lista de pacotes para a Esteira Interativa de Robozinhos
  cyberPacotesInspecionadosCache = [];
  if (a.tipo === 'web_tls') {
    const tls = det.tls || {};
    const hdrTxt = Object.entries(det.todos_headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n');
    cyberPacotesInspecionadosCache.push({
      host_ip: det.host || a.alvo,
      porta: String(det.url || a.alvo).startsWith('http://') ? 80 : 443,
      transporte: 'TCP',
      servico: String(det.url || a.alvo).startsWith('http://') ? 'HTTP' : 'HTTPS',
      protocolo_detectado: tls.versao || (String(det.url || a.alvo).startsWith('http://') ? 'HTTP' : 'HTTPS/TLS'),
      criptografado: !tls.erro && !String(det.url || a.alvo).startsWith('http://'),
      status_criptografia: !tls.erro ? `Criptografado (${tls.versao || 'TLS'} ${tls.cifra || ''})` : 'Texto Claro / Falha TLS',
      tls_resumo: tls.versao ? `${tls.versao} ${tls.cifra || ''} (${tls.bits || 0} bits)` : (tls.erro || ''),
      latencia_ms: det.tempo_resposta_ms || 0,
      bytes_recebidos: hdrTxt.length,
      banner: `HTTP ${det.http_status || '-'} • ${det.servidor || 'Servidor oculto'}`,
      pacote_texto: hdrTxt || `HTTP ${det.http_status || det.http_erro || '-'}`,
      pacote_hex: '',
      severidade: tls.erro ? 'Alta' : 'Informativa',
      recomendacao: tls.erro ? 'Corrigir certificado TLS na porta 443.' : 'Manter TLS 1.2/1.3 e cabeçalhos OWASP ativos.',
    });
  } else {
    (Array.isArray(det.hosts) ? det.hosts : []).forEach(h => {
      (Array.isArray(h.portas) ? h.portas : []).forEach(p => {
        if (typeof p === 'object' && p !== null) {
          cyberPacotesInspecionadosCache.push({ ...p, host_ip: h.ip || a.alvo });
        }
      });
    });
  }

  const idxClaro = cyberPacotesInspecionadosCache.findIndex(pk => !pk.criptografado);
  cyberPacoteSelecionadoIdx = cyberPacotesInspecionadosCache.length > 0 ? (idxClaro >= 0 ? idxClaro : 0) : -1;
  cyberPacoteSubAba = 'conteudo';

  const esteiraRobosHtml = cyberPacotesInspecionadosCache.length === 0 ? '' : `
    <div class="p-3.5 rounded-2xl bg-gradient-to-r from-violet-50 via-fuchsia-50/60 to-sky-50 dark:from-[#1C1633] dark:via-[#231942] dark:to-[#161B33] border border-violet-200 dark:border-violet-800 space-y-3">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div class="font-extrabold text-slate-900 dark:text-white text-xs">🤖 Menu Interativo de Pacotes &amp; Criptografia (${cyberPacotesInspecionadosCache.length})</div>
          <div class="text-[10.5px] text-slate-500 dark:text-violet-300/80">Clique em qualquer robozinho carregando um pacote para abrir a aba com o conteúdo trafegado, HEX e status de criptografia.</div>
        </div>
        <div class="flex items-center gap-1.5 text-[10px] font-bold">
          <span class="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800">🔒 ${cyberPacotesInspecionadosCache.filter(x => x.criptografado).length} Criptografado(s)</span>
          <span class="px-2 py-0.5 rounded-full bg-rose-100 text-rose-700">🔓 ${cyberPacotesInspecionadosCache.filter(x => !x.criptografado).length} Texto Claro</span>
        </div>
      </div>
      <div id="esteiraRobosPacotesCyber" class="grid sm:grid-cols-2 lg:grid-cols-3 gap-2"></div>
      <div id="abaConteudoPacoteCyber" class="hidden p-3.5 rounded-xl bg-white dark:bg-[#141024] border border-violet-300 dark:border-violet-700 shadow-inner space-y-2.5"></div>
    </div>
  `;

  const achadosHtml = achados.length === 0
    ? '<p class="text-emerald-700 dark:text-emerald-300 font-semibold">✅ Nenhuma vulnerabilidade crítica ou pendência detectada nesta varredura.</p>'
    : achados.map(item => `
      <div class="p-2.5 rounded-xl bg-white dark:bg-[#1C1633] border border-violet-200/80 dark:border-violet-800/70 space-y-1">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <span class="font-bold text-slate-900 dark:text-white">${escapeHtml(item.titulo || 'Achado')}</span>
          <span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${corSev(item.severidade || 'Média')}">${escapeHtml(item.severidade || 'Média')}</span>
        </div>
        ${item.recomendacao ? `<p class="text-[11px] text-slate-600 dark:text-violet-200">🛠️ <b>Mitigação:</b> ${escapeHtml(item.recomendacao)}</p>` : ''}
      </div>
    `).join('');

  box.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-violet-100 dark:border-violet-900/60 pb-3">
      <div>
        <div class="flex flex-wrap items-center gap-2">
          <h3 class="text-sm font-extrabold text-slate-900 dark:text-white">🔎 Relatório Completo da Varredura: ${escapeHtml(a.alvo)}</h3>
          <span class="px-2.5 py-0.5 rounded-full text-xs font-extrabold ${a.score >= 80 ? 'bg-emerald-100 text-emerald-800' : (a.score >= 50 ? 'bg-amber-100 text-amber-800' : 'bg-rose-100 text-rose-800')}">Score ${a.score}/100</span>
        </div>
        <p class="text-[11px] text-slate-500 dark:text-violet-300/80">Modo: <b>${escapeHtml(a.tipo)}</b> • Executado por ${escapeHtml(a.executado_por || 'Sistema')} • ${formatarDataBR(a.executado_em)}</p>
      </div>
      <div class="flex items-center gap-1.5 flex-wrap">
        <button type="button" onclick="baixarDocumentoAuditoriaCyber('${escapeHtml(a.id)}', 'txt')" class="px-3 py-1.5 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-[11px] font-bold">📄 Baixar Documento (.txt)</button>
        <button type="button" onclick="baixarDocumentoAuditoriaCyber('${escapeHtml(a.id)}', 'md')" class="px-2.5 py-1.5 rounded-xl bg-violet-600 hover:bg-violet-700 text-white text-[11px] font-bold">📝 .md</button>
        <button type="button" onclick="copiarRelatorioAuditoriaCyber()" class="px-2.5 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-bold">📋 Copiar</button>
        <button type="button" onclick="fecharDetalheAuditoriaCyber()" class="px-2.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 text-[11px] font-bold">✕ Fechar</button>
      </div>
    </div>
    ${esteiraRobosHtml}
    ${corpoHtml}
    ${dirsHtml}
    <div class="space-y-2 pt-2 border-t border-violet-100 dark:border-violet-900/60">
      <div class="font-extrabold text-slate-900 dark:text-white">🐞 Vulnerabilidades &amp; Pontos de Atenção Encontrados (${achados.length})</div>
      <div class="space-y-2">${achadosHtml}</div>
    </div>
  `;
  box.classList.remove('hidden');
  renderizarEsteiraRobosPacotes();
  renderizarAbaConteudoPacoteCyber();
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function copiarRelatorioAuditoriaCyber() {
  const a = ultimaAuditoriaDetalhadaCyber;
  if (!a) return;
  const texto = JSON.stringify(a, null, 2);
  try {
    await navigator.clipboard.writeText(texto);
    mostrarToast('Relatório completo da varredura copiado!', 'sucesso');
  } catch (e) {
    mostrarToast('Não foi possível copiar automaticamente.', 'erro');
  }
}

function baixarDocumentoAuditoriaCyber(auditoriaId, formato = 'txt') {
  if (!auditoriaId) return;
  const ext = formato === 'md' ? 'md' : (formato === 'json' ? 'json' : 'txt');
  baixarArquivoAutenticado(
    `/cyber/auditorias/${encodeURIComponent(auditoriaId)}/documento?formato=${encodeURIComponent(ext)}`,
    `relatorio_portas_protocolos_${auditoriaId}.${ext}`
  );
}

function baixarColetorCyber(formato) {
  const nome = formato === 'py' ? 'sysfix_coletor_lan.py' : 'sysfix_coletor_lan.ps1';
  baixarArquivoAutenticado(`/cyber/coletor?formato=${encodeURIComponent(formato)}`, nome);
}

async function importarAuditoriaLanJson(event) {
  const file = event.target.files && event.target.files[0];
  if (!file) return;
  try {
    const texto = await file.text();
    const payload = JSON.parse(texto);
    const res = await apiFetch('/cyber/auditorias/importar', {
      method: 'POST',
      body: JSON.stringify({ payload }),
    });
    if (!res.ok) {
      mostrarToast(await extrairErroResposta(res, 'Erro ao importar JSON do coletor.'), 'erro');
      return;
    }
    const data = await res.json();
    mostrarToast(`Coleta local importada! Score ${data.auditoria.score}/100 (${data.achados_criados} achados).`, 'sucesso');
    event.target.value = '';
    renderizarDetalheAuditoriaCyber(data.auditoria);
    await Promise.all([carregarResumoCyber(), carregarAchadosCyber()]);
  } catch (e) {
    mostrarToast('Arquivo JSON de coleta inválido.', 'erro');
  }
}

// ==============================================================================
// PURPLE-BOT: SIMULADOR DEFENSIVO EM TEMPO REAL (ALVO, DOCUMENTO, E-MAIL & LAB)
// ==============================================================================

let purpleModoAtual = 'alvo';
let ultimoRelatorioPurpleBot = null;

function alternarModoPurpleBot(modo) {
  purpleModoAtual = modo;
  const act = 'px-3 py-1.5 rounded-xl font-extrabold bg-fuchsia-600 text-white shadow-sm';
  const inact = 'px-3 py-1.5 rounded-xl font-bold bg-violet-50 dark:bg-[#1C1633] text-violet-800 dark:text-violet-200 border border-violet-200 dark:border-violet-800';
  ['alvo', 'documento', 'email', 'cenarios'].forEach(k => {
    document.getElementById(`purpleModo_${k}`)?.classList.toggle('hidden', k !== modo);
    const btn = document.getElementById(`btnPurpleModo_${k}`);
    if (btn) btn.className = k === modo ? act : inact;
  });
}

function _iniciarConsoleTempoRealPurple(containerId, titulo, etapasIniciais) {
  const box = document.getElementById(containerId);
  if (!box) return;
  box.innerHTML = `
    <div class="p-4 rounded-2xl bg-slate-950 text-emerald-300 font-mono text-[11px] space-y-2 border border-fuchsia-500/40 shadow-lg">
      <div class="flex items-center justify-between gap-2 border-b border-slate-800 pb-2">
        <span class="font-extrabold text-fuchsia-300">🤖 ${escapeHtml(titulo)}</span>
        <span class="px-2 py-0.5 rounded bg-fuchsia-600/30 text-fuchsia-200 text-[10px] animate-pulse">● EXECUTANDO EM TEMPO REAL</span>
      </div>
      <div class="space-y-1.5">
        ${etapasIniciais.map((st, idx) => `<div class="text-slate-300">[00:0${idx + 1}] ⏳ ${escapeHtml(st)}</div>`).join('')}
      </div>
    </div>
  `;
}

function _renderizarTimelineTempoRealPurple(containerId, data) {
  const box = document.getElementById(containerId);
  if (!box || !data) return;
  ultimoRelatorioPurpleBot = data;

  const timeline = Array.isArray(data.timeline_execucao) ? data.timeline_execucao : [];
  const score = data.nivel_defesa_percent ?? 100;
  const scoreCls = score >= 80 ? 'bg-emerald-100 text-emerald-800' : (score >= 50 ? 'bg-amber-100 text-amber-800' : 'bg-rose-100 text-rose-800');
  const iconSt = (st) => st === 'ok' ? '✅' : (st === 'critico' ? '🚨' : (st === 'alerta' ? '⚠️' : '🔍'));
  const txtSt = (st) => st === 'ok' ? 'text-emerald-300' : (st === 'critico' ? 'text-rose-400' : (st === 'alerta' ? 'text-amber-300' : 'text-sky-300'));

  let extrasHtml = '';

  if (data.modo === 'alvo') {
    const achs = Array.isArray(data.achados) ? data.achados : [];
    extrasHtml = `
      <div class="space-y-2">
        <div class="font-extrabold text-slate-900 dark:text-white">🐞 Pontos Encontrados &amp; Blindagem Blue Team (${achs.length})</div>
        ${achs.length === 0
          ? '<p class="text-emerald-700 dark:text-emerald-300 font-semibold">✅ Nenhuma exposição crítica encontrada neste alvo.</p>'
          : achs.map(a => `
            <div class="p-3 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/80 dark:border-violet-800 space-y-1">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <span class="font-bold text-slate-900 dark:text-white">${escapeHtml(a.titulo)}</span>
                <span class="px-2 py-0.5 rounded text-[10px] font-extrabold bg-rose-100 text-rose-800">${escapeHtml(a.severidade || 'Média')}</span>
              </div>
              ${a.evidencia ? `<div class="text-[10px] font-mono text-slate-600 dark:text-violet-300 break-all">${escapeHtml(a.evidencia)}</div>` : ''}
              ${a.recomendacao ? `<div class="text-[11px] text-emerald-800 dark:text-emerald-300">🛡️ <b>Mitigação:</b> ${escapeHtml(a.recomendacao)}</div>` : ''}
            </div>
          `).join('')}
      </div>
    `;
  } else if (data.modo === 'documento') {
    const inds = Array.isArray(data.indicadores) ? data.indicadores : [];
    const urls = Array.isArray(data.urls_encontradas) ? data.urls_encontradas : [];
    extrasHtml = `
      <div class="grid sm:grid-cols-2 gap-2 text-[11px]">
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200 dark:border-violet-800">
          <div class="text-[10px] font-bold uppercase text-slate-400">Arquivo &amp; Assinatura Real</div>
          <div class="font-bold text-slate-900 dark:text-white">${escapeHtml(data.arquivo)} (${escapeHtml(String(data.tamanho_bytes || 0))} bytes)</div>
          <div class="text-[10px] text-violet-700 dark:text-violet-300">${escapeHtml(data.assinatura_real || '-')}</div>
        </div>
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200 dark:border-violet-800">
          <div class="text-[10px] font-bold uppercase text-slate-400">Hashes Criptográficos</div>
          <div class="font-mono text-[9.5px] break-all"><b>SHA-256:</b> ${escapeHtml(data.hashes?.sha256 || '-')}</div>
          <div class="font-mono text-[9.5px] break-all"><b>MD5:</b> ${escapeHtml(data.hashes?.md5 || '-')}</div>
        </div>
      </div>
      <div class="space-y-1.5">
        <div class="font-extrabold text-slate-900 dark:text-white">🚨 Indicadores Detectados (${inds.length}) — Classificação: ${escapeHtml(data.nivel_risco || '-')}</div>
        ${inds.length === 0
          ? '<p class="text-emerald-700 dark:text-emerald-300 font-semibold">✅ Nenhum indicador estático malicioso encontrado.</p>'
          : inds.map(i => `
            <div class="p-2.5 rounded-xl bg-rose-50/80 dark:bg-rose-950/25 border border-rose-200 dark:border-rose-900 space-y-0.5">
              <div class="font-bold text-rose-800 dark:text-rose-300">[${escapeHtml(i.severidade)}] ${escapeHtml(i.titulo)}</div>
              <div class="text-[11px] text-slate-700 dark:text-rose-100/90">${escapeHtml(i.detalhe)}</div>
            </div>
          `).join('')}
      </div>
      ${urls.length ? `<div class="p-2.5 rounded-xl bg-slate-50 dark:bg-[#0B0816] border border-violet-200 dark:border-violet-800 text-[10px] font-mono break-all"><b>URLs extraídas (${urls.length}):</b><br>${urls.map(u => escapeHtml(u)).join('<br>')}</div>` : ''}
      <div class="p-3 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-900 space-y-1">
        <div class="font-extrabold text-emerald-800 dark:text-emerald-300">🛡️ Recomendações</div>
        <ul class="list-disc pl-5 space-y-0.5 text-[11px]">${(data.recomendacoes || []).map(r => `<li>${escapeHtml(r)}</li>`).join('')}</ul>
      </div>
    `;
  } else if (data.modo === 'email') {
    const dns = data.autenticacao_dns || {};
    const inds = Array.isArray(data.indicadores) ? data.indicadores : [];
    extrasHtml = `
      <div class="grid sm:grid-cols-3 gap-2 text-[10.5px]">
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200 dark:border-violet-800">
          <div class="font-bold text-slate-400 uppercase">MX</div>
          <div class="font-mono break-all mt-0.5">${escapeHtml((dns.mx || []).join(', ') || 'Ausente')}</div>
        </div>
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200 dark:border-violet-800">
          <div class="font-bold text-slate-400 uppercase">SPF</div>
          <div class="font-mono break-all mt-0.5">${escapeHtml(dns.spf || 'Ausente')}</div>
        </div>
        <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200 dark:border-violet-800">
          <div class="font-bold text-slate-400 uppercase">DMARC</div>
          <div class="font-mono break-all mt-0.5">${escapeHtml(dns.dmarc || 'Ausente')}</div>
        </div>
      </div>
      <div class="space-y-1.5">
        <div class="font-extrabold text-slate-900 dark:text-white">🚨 Alertas de Phishing / Spoofing (${inds.length}) — ${escapeHtml(data.nivel_risco || '-')}</div>
        ${inds.length === 0
          ? '<p class="text-emerald-700 dark:text-emerald-300 font-semibold">✅ Domínio autenticado e sem alertas de phishing encontrados.</p>'
          : inds.map(i => `
            <div class="p-2.5 rounded-xl bg-amber-50/80 dark:bg-amber-950/25 border border-amber-200 dark:border-amber-900 space-y-0.5">
              <div class="font-bold text-amber-900 dark:text-amber-300">[${escapeHtml(i.severidade)}] ${escapeHtml(i.titulo)}</div>
              <div class="text-[11px] text-slate-700 dark:text-amber-100/90">${escapeHtml(i.detalhe)}</div>
            </div>
          `).join('')}
      </div>
      <div class="p-3 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-900 space-y-1">
        <div class="font-extrabold text-emerald-800 dark:text-emerald-300">🛡️ Recomendações Anti-Phishing</div>
        <ul class="list-disc pl-5 space-y-0.5 text-[11px]">${(data.recomendacoes || []).map(r => `<li>${escapeHtml(r)}</li>`).join('')}</ul>
      </div>
    `;
  }

  box.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2">
      <span class="px-3 py-1 rounded-full text-xs font-extrabold ${scoreCls}">Nível de Proteção / Segurança: ${score}/100</span>
      <button type="button" onclick="copiarRelatorioPurpleBot()" class="px-3 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-bold">📋 Copiar Relatório</button>
    </div>

    <div class="p-4 rounded-2xl bg-slate-950 text-slate-100 font-mono text-[11px] space-y-2 border border-fuchsia-500/40 shadow-md">
      <div class="flex items-center justify-between border-b border-slate-800 pb-1.5 text-[10px] text-fuchsia-300 font-bold">
        <span>🖥️ EXECUÇÃO PASSO A PASSO (TEMPO REAL)</span>
        <span>${timeline.length} fase(s) concluída(s)</span>
      </div>
      <div class="space-y-2 max-h-64 overflow-y-auto custom-scrollbar pr-1">
        ${timeline.map(step => `
          <div class="p-2 rounded-lg bg-slate-900/90 border border-slate-800 space-y-0.5">
            <div class="flex items-center justify-between gap-2">
              <span class="font-bold ${txtSt(step.status)}">${iconSt(step.status)} ${escapeHtml(step.fase)} — ${escapeHtml(step.titulo)}</span>
              <span class="text-[9.5px] text-slate-400">+${escapeHtml(String(step.tempo_ms || 0))}ms</span>
            </div>
            <div class="text-[10.5px] text-slate-300 font-sans">${escapeHtml(step.detalhe || '')}</div>
          </div>
        `).join('')}
      </div>
    </div>

    ${extrasHtml}
  `;
}

async function copiarRelatorioPurpleBot() {
  if (!ultimoRelatorioPurpleBot) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(ultimoRelatorioPurpleBot, null, 2));
    mostrarToast('Relatório completo do Purple-Bot copiado!', 'sucesso');
  } catch (e) {
    mostrarToast('Não foi possível copiar automaticamente.', 'erro');
  }
}

async function executarPurpleAlvo(event) {
  event.preventDefault();
  const alvo = document.getElementById('purple_alvo_input')?.value.trim() || '';
  const cenarioId = document.getElementById('purple_alvo_cenario')?.value || 'owasp_web_headers';
  const registrarPlano = Boolean(document.getElementById('purple_alvo_registrar')?.checked);
  const btn = document.getElementById('btnExecutarPurpleAlvo');
  if (!alvo) return;
  if (btn) btn.disabled = true;
  renderizarCyberBotsDock(true);
  _iniciarConsoleTempoRealPurple('abaTempoRealPurpleBot', `Simulação Defensiva em ${alvo}`, [
    'Validando autorização Gov-Key e proteção Anti-SSRF...',
    'Executando reconhecimento defensivo (DNS / TLS / Portas / Diretórios HEAD)...',
    'Montando relatório passo a passo e plano de mitigação Blue Team...',
  ]);
  try {
    const res = await apiFetch('/cyber/laboratorio/alvo', {
      method: 'POST',
      body: JSON.stringify({ alvo, cenario_id: cenarioId, registrar_plano: registrarPlano }),
    });
    if (!res.ok) {
      const msg = await extrairErroResposta(res, 'Erro ao executar simulação no alvo.');
      mostrarToast(msg, 'erro');
      document.getElementById('abaTempoRealPurpleBot').innerHTML = `<div class="p-3 rounded-xl bg-rose-50 text-rose-700 font-bold">❌ ${escapeHtml(msg)}</div>`;
      return;
    }
    const d = await res.json();
    _renderizarTimelineTempoRealPurple('abaTempoRealPurpleBot', d);
    mostrarToast(`Simulação Purple-Bot concluída! Nível de Defesa: ${d.nivel_defesa_percent}/100`, 'sucesso');
    if (d.achados_gerados > 0) {
      await Promise.all([carregarAchadosCyber(), carregarResumoCyber()]);
    }
  } finally {
    if (btn) btn.disabled = false;
    renderizarCyberBotsDock(false);
  }
}

async function executarPurpleDocumento(event) {
  event.preventDefault();
  const inp = document.getElementById('purple_doc_file');
  const file = inp?.files && inp.files[0];
  if (!file) return;
  if (file.size > 5 * 1024 * 1024) {
    mostrarToast('O arquivo excede o limite de 5 MB.', 'erro');
    return;
  }
  const btn = document.getElementById('btnExecutarPurpleDoc');
  if (btn) btn.disabled = true;
  renderizarCyberBotsDock(true);
  _iniciarConsoleTempoRealPurple('abaTempoRealPurpleDoc', `Scanner Estático: ${file.name}`, [
    'Calculando hashes SHA-256 e MD5 do arquivo...',
    'Inspecionando magic bytes (assinatura real vs extensão)...',
    'Verificando macros VBA, scripts em PDF, padrões suspeitos e URLs...',
  ]);
  try {
    const b64 = await lerArquivoBase64(file);
    const res = await apiFetch('/cyber/laboratorio/documento', {
      method: 'POST',
      body: JSON.stringify({ filename: file.name, conteudo_base64: b64 }),
    });
    if (!res.ok) {
      const msg = await extrairErroResposta(res, 'Erro ao escanear documento.');
      mostrarToast(msg, 'erro');
      document.getElementById('abaTempoRealPurpleDoc').innerHTML = `<div class="p-3 rounded-xl bg-rose-50 text-rose-700 font-bold">❌ ${escapeHtml(msg)}</div>`;
      return;
    }
    const d = await res.json();
    _renderizarTimelineTempoRealPurple('abaTempoRealPurpleDoc', d);
    mostrarToast(`Documento analisado: ${d.nivel_risco} (${d.nivel_defesa_percent}/100)`, d.nivel_defesa_percent >= 80 ? 'sucesso' : 'erro');
  } finally {
    if (btn) btn.disabled = false;
    renderizarCyberBotsDock(false);
  }
}

async function executarPurpleEmail(event) {
  event.preventDefault();
  const emailOuDom = document.getElementById('purple_email_input')?.value.trim() || '';
  const conteudo = document.getElementById('purple_email_conteudo')?.value.trim() || '';
  if (!emailOuDom) return;
  const btn = document.getElementById('btnExecutarPurpleEmail');
  if (btn) btn.disabled = true;
  renderizarCyberBotsDock(true);
  _iniciarConsoleTempoRealPurple('abaTempoRealPurpleEmail', `Verificando E-mail: ${emailOuDom}`, [
    'Validando sintaxe, domínio e proteção contra punycode...',
    'Consultando registros DNS MX, SPF (v=spf1) e DMARC (_dmarc)...',
    'Inspecionando sinais de engenharia social e links suspeitos...',
  ]);
  try {
    const res = await apiFetch('/cyber/laboratorio/email', {
      method: 'POST',
      body: JSON.stringify({ email_ou_dominio: emailOuDom, conteudo_email: conteudo }),
    });
    if (!res.ok) {
      const msg = await extrairErroResposta(res, 'Erro ao verificar e-mail.');
      mostrarToast(msg, 'erro');
      document.getElementById('abaTempoRealPurpleEmail').innerHTML = `<div class="p-3 rounded-xl bg-rose-50 text-rose-700 font-bold">❌ ${escapeHtml(msg)}</div>`;
      return;
    }
    const d = await res.json();
    _renderizarTimelineTempoRealPurple('abaTempoRealPurpleEmail', d);
    mostrarToast(`Verificação concluída: ${d.nivel_risco} (${d.nivel_defesa_percent}/100)`, d.nivel_defesa_percent >= 80 ? 'sucesso' : 'erro');
  } finally {
    if (btn) btn.disabled = false;
    renderizarCyberBotsDock(false);
  }
}

async function carregarLaboratorioCyber() {
  const res = await apiFetch('/cyber/laboratorio');
  if (!res.ok) return;
  cyberCenariosCache = await res.json();
  if (!cyberCenarioSelecionadoId && cyberCenariosCache.length > 0) {
    cyberCenarioSelecionadoId = cyberCenariosCache[0].id;
  }
  renderizarLaboratorioCyber();
}

function selecionarCenarioDidatico(id) {
  cyberCenarioSelecionadoId = id;
  document.getElementById('resultadoSimulacaoDidatica')?.classList.add('hidden');
  renderizarLaboratorioCyber();
}

function renderizarLaboratorioCyber() {
  const lista = document.getElementById('listaCenariosDidaticos');
  const det = document.getElementById('detalheCenarioDidatico');
  if (!lista || !det) return;

  lista.innerHTML = cyberCenariosCache.map(c => {
    const ativo = c.id === cyberCenarioSelecionadoId;
    return `
      <button type="button" onclick="selecionarCenarioDidatico('${escapeHtml(c.id)}')"
        class="w-full p-3 rounded-xl border text-left transition-all ${ativo ? 'bg-violet-600 text-white border-violet-500 shadow-md' : 'bg-violet-50/60 dark:bg-[#1C1633] text-slate-900 dark:text-white border-violet-200 dark:border-violet-800 hover:border-violet-400'}">
        <div class="flex items-center justify-between gap-2">
          <span class="font-extrabold text-xs">${escapeHtml(c.icone || '🎯')} ${escapeHtml(c.nome)}</span>
          <span class="px-1.5 py-0.5 rounded text-[9px] font-extrabold ${ativo ? 'bg-white/20 text-white' : 'bg-rose-100 text-rose-700'}">${escapeHtml(c.risco)}</span>
        </div>
        <div class="text-[10px] mt-1 ${ativo ? 'text-violet-100' : 'text-slate-500 dark:text-violet-300/80'}">${escapeHtml(c.categoria)}</div>
      </button>
    `;
  }).join('');

  const c = cyberCenariosCache.find(x => x.id === cyberCenarioSelecionadoId);
  if (!c) return;
  const podeGerir = temPermissao('gerenciar_auditoria_cyber');

  det.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-violet-100 dark:border-violet-900/60 pb-3">
      <div>
        <span class="px-2 py-0.5 rounded bg-violet-100 dark:bg-violet-900/60 text-violet-800 dark:text-violet-200 text-[10px] font-bold">${escapeHtml(c.categoria)}</span>
        <h3 class="text-base font-extrabold text-slate-900 dark:text-white mt-1">${escapeHtml(c.icone || '')} ${escapeHtml(c.nome)}</h3>
      </div>
      <div class="flex flex-wrap gap-2">
        <button type="button" onclick="executarSimulacaoDidatica(false)" class="px-3.5 py-2 rounded-xl bg-violet-600 hover:bg-violet-700 text-white font-bold shadow-sm">
          🧪 Testar Minha Rede / Empresa
        </button>
        ${podeGerir ? `
          <button type="button" onclick="executarSimulacaoDidatica(true)" class="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white font-bold shadow-sm">
            🛡️ Testar e Gerar Plano de Mitigação
          </button>
        ` : ''}
      </div>
    </div>

    <div class="grid md:grid-cols-2 gap-3">
      <div class="p-3.5 rounded-xl bg-rose-50/70 dark:bg-rose-950/20 border border-rose-200 dark:border-rose-900/60 space-y-1.5">
        <div class="font-extrabold text-rose-700 dark:text-rose-300">🔴 1. Como o Ataque Funciona (Anatomia)</div>
        <pre class="whitespace-pre-wrap font-sans text-[11px] leading-relaxed text-slate-700 dark:text-rose-100/90">${escapeHtml(c.anatomia_ataque)}</pre>
      </div>
      <div class="p-3.5 rounded-xl bg-amber-50/70 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-900/60 space-y-1.5">
        <div class="font-extrabold text-amber-800 dark:text-amber-300">🔎 2. Como Buscar essa Falha na Rede</div>
        <pre class="whitespace-pre-wrap font-sans text-[11px] leading-relaxed text-slate-700 dark:text-amber-100/90">${escapeHtml(c.como_buscar_falha)}</pre>
      </div>
    </div>

    <div class="p-4 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-900/60 space-y-2">
      <div class="font-extrabold text-emerald-800 dark:text-emerald-300">🛡️ 3. Passo a Passo de Mitigação &amp; Blindagem (Blue Team)</div>
      <ul class="list-disc pl-5 space-y-1 text-[11px] text-slate-700 dark:text-emerald-100/90">
        ${(c.passo_a_passo_mitigacao || []).map(p => `<li>${escapeHtml(p)}</li>`).join('')}
      </ul>
      <div class="pt-1">
        <span class="text-[10px] font-bold uppercase text-slate-500 dark:text-violet-300">Comando / Verificação Defensiva:</span>
        <code class="block mt-1 px-3 py-2 rounded-lg bg-slate-900 text-emerald-300 font-mono text-[11px] overflow-x-auto">${escapeHtml(c.comando_diagnostico || '')}</code>
      </div>
    </div>
  `;
}

async function executarSimulacaoDidatica(registrarPlano = false) {
  if (!cyberCenarioSelecionadoId) return;
  renderizarCyberBotsDock(true);
  try {
    const res = await apiFetch('/cyber/laboratorio/simular', {
      method: 'POST',
      body: JSON.stringify({ cenario_id: cyberCenarioSelecionadoId, registrar_plano: registrarPlano }),
    });
    if (!res.ok) {
      mostrarToast(await extrairErroResposta(res, 'Erro ao simular diagnóstico.'), 'erro');
      return;
    }
    const d = await res.json();
    const box = document.getElementById('resultadoSimulacaoDidatica');
    if (box) {
      box.classList.remove('hidden');
      box.innerHTML = `
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="font-extrabold text-sm text-slate-900 dark:text-white">📊 Resultado do Diagnóstico Interno</div>
          <span class="px-3 py-1 rounded-full text-xs font-extrabold ${d.nivel_defesa_percent >= 80 ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-800'}">Nível de Proteção: ${d.nivel_defesa_percent}%</span>
        </div>
        <div class="space-y-1.5">
          ${(d.verificacoes || []).map(v => `
            <div class="flex items-center justify-between gap-2 p-2 rounded-lg bg-white dark:bg-[#141024] border border-violet-200/70 dark:border-violet-800">
              <span>${v.ok ? '✅' : '⚠️'} <b>${escapeHtml(v.item)}</b></span>
              <span class="text-[11px] text-slate-500 dark:text-violet-300">${escapeHtml(v.detalhe)}</span>
            </div>
          `).join('')}
        </div>
        ${d.achados_gerados > 0 ? `<div class="text-xs font-bold text-emerald-700 dark:text-emerald-300">✓ ${d.achados_gerados} plano(s) de mitigação enviado(s) para a aba Vulnerabilidades!</div>` : ''}
      `;
    }
    if (d.achados_gerados > 0) {
      await Promise.all([carregarAchadosCyber(), carregarResumoCyber()]);
    }
  } finally {
    renderizarCyberBotsDock(false);
  }
}

// ==============================================================================
// AUTOMAÇÕES DE DEFESA DE REDE & CAÇA POR FALHAS
// ==============================================================================

function ajustarPlaceholderAlvoAutomacao() {
  const tipo = document.getElementById('aut_cyb_tipo')?.value || '';
  const inp = document.getElementById('aut_cyb_alvo');
  if (!inp) return;
  if (tipo === 'monitor_ssl_headers') {
    inp.value = '';
    inp.placeholder = 'Ex: suaempresa.com.br';
  } else if (tipo === 'varredura_portas_criticas') {
    inp.value = '192.168.1.0/24';
    inp.placeholder = 'Ex: 192.168.1.0/24';
  } else {
    inp.value = 'Ambiente Interno';
    inp.placeholder = 'Ambiente Interno';
  }
}

let ultimaAutomacaoDetalhadaCyber = null;

function abrirDetalheAutoShield(idx) {
  const t = (cyberAutomacoesCache || [])[idx];
  if (t) renderizarDetalheAutoShield(t);
}

function fecharDetalheAutoShield() {
  document.getElementById('painelDetalheAutoShield')?.classList.add('hidden');
}

function renderizarDetalheAutoShield(t) {
  const box = document.getElementById('painelDetalheAutoShield');
  if (!box || !t) return;
  ultimaAutomacaoDetalhadaCyber = t;

  const itens = Array.isArray(t.ultimos_itens_afetados) ? t.ultimos_itens_afetados : [];
  const achados = Array.isArray(t.ultimos_achados) ? t.ultimos_achados : [];
  const plano = Array.isArray(t.ultimo_plano_resolucao) ? t.ultimo_plano_resolucao : [];

  const corSev = (sev) => sev === 'Crítica'
    ? 'bg-rose-600 text-white'
    : (sev === 'Alta'
      ? 'bg-orange-500 text-white'
      : (sev === 'Média' ? 'bg-amber-400 text-slate-900' : 'bg-sky-100 text-sky-800'));

  const itensHtml = itens.length === 0
    ? '<p class="text-emerald-700 dark:text-emerald-300 font-semibold">✅ Nenhum item vulnerável ou pendente detectado nesta verificação.</p>'
    : `
      <div class="overflow-x-auto rounded-xl border border-violet-200 dark:border-violet-800">
        <table class="w-full text-left text-[11px] border-collapse">
          <thead class="bg-violet-50 dark:bg-[#1C1633] text-violet-900 dark:text-violet-200 font-bold">
            <tr><th class="p-2">Tipo</th><th class="p-2">Item / Alvo</th><th class="p-2">Detalhe Encontrado</th><th class="p-2">Status</th></tr>
          </thead>
          <tbody>
            ${itens.map(it => `
              <tr class="border-b border-violet-100 dark:border-violet-900/50">
                <td class="p-2 font-bold text-violet-700 dark:text-violet-300">${escapeHtml(it.tipo || '-')}</td>
                <td class="p-2 font-semibold text-slate-900 dark:text-white">${escapeHtml(it.nome || '-')}</td>
                <td class="p-2 text-slate-600 dark:text-violet-200">${escapeHtml(it.detalhe || '-')}</td>
                <td class="p-2"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${corSev(it.status || 'Média')}">${escapeHtml(it.status || 'Alerta')}</span></td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    `;

  const achadosHtml = achados.length === 0
    ? '<p class="text-emerald-700 dark:text-emerald-300 font-semibold">✅ Nenhuma vulnerabilidade aberta nesta rotina.</p>'
    : achados.map(a => `
      <div class="p-3 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/80 dark:border-violet-800/70 space-y-1.5">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex flex-wrap items-center gap-1.5">
            <span class="px-2 py-0.5 rounded text-[10px] font-extrabold ${corSev(a.severidade || 'Média')}">${escapeHtml(a.severidade || 'Média')}</span>
            ${a.cvss_score ? `<span class="px-2 py-0.5 rounded bg-slate-900 text-amber-300 font-mono text-[10px] font-bold">CVSS ${escapeHtml(String(a.cvss_score))}</span>` : ''}
            ${a.cve_cwe ? `<span class="px-2 py-0.5 rounded bg-violet-100 dark:bg-violet-900/60 text-violet-800 dark:text-violet-200 text-[10px] font-bold">${escapeHtml(a.cve_cwe)}</span>` : ''}
            <span class="font-extrabold text-slate-900 dark:text-white">${escapeHtml(a.titulo || 'Achado')}</span>
          </div>
          <span class="text-[10px] font-bold text-slate-500 dark:text-violet-300">⏱️ SLA: ${escapeHtml(a.sla_recomendado || '30 dias')}</span>
        </div>
        ${a.evidencia ? `<div class="p-2 rounded-lg bg-slate-900 text-emerald-300 font-mono text-[10px] break-all"><b>Evidência:</b> ${escapeHtml(a.evidencia)}</div>` : ''}
        <div class="grid md:grid-cols-2 gap-2 text-[11px]">
          <div class="p-2 rounded-lg bg-white dark:bg-[#141024] border border-violet-100 dark:border-violet-900/50">
            <b class="text-violet-800 dark:text-violet-300 block">📘 Causa Técnica:</b>
            <span class="text-slate-700 dark:text-violet-100">${escapeHtml(a.descricao_tecnica || '-')}</span>
          </div>
          <div class="p-2 rounded-lg bg-rose-50/70 dark:bg-rose-950/20 border border-rose-200/60 dark:border-rose-900/50">
            <b class="text-rose-700 dark:text-rose-300 block">⚠️ Impacto:</b>
            <span class="text-slate-700 dark:text-rose-100/90">${escapeHtml(a.impacto || '-')}</span>
          </div>
        </div>
      </div>
    `).join('');

  const planoHtml = plano.length === 0
    ? '<p class="text-emerald-700 dark:text-emerald-300 font-semibold">✅ Ambiente conforme — nenhuma ação corretiva urgente necessária.</p>'
    : plano.map(p => `
      <div class="p-3.5 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-900/60 space-y-2">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="font-extrabold text-emerald-900 dark:text-emerald-200">
            Prioridade #${escapeHtml(String(p.prioridade))} — ${escapeHtml(p.titulo)}
          </div>
          <div class="flex items-center gap-1.5">
            <span class="px-2 py-0.5 rounded text-[10px] font-extrabold ${corSev(p.severidade)}">${escapeHtml(p.severidade)}</span>
            <span class="px-2 py-0.5 rounded bg-white dark:bg-[#141024] border border-emerald-200 dark:border-emerald-800 text-[10px] font-bold">⏱️ ${escapeHtml(p.sla || '30 dias')}</span>
          </div>
        </div>
        ${p.o_que_fazer ? `<p class="text-[11px] text-slate-700 dark:text-emerald-100"><b>🎯 Ação Direta:</b> ${escapeHtml(p.o_que_fazer)}</p>` : ''}
        ${(p.passos || []).length ? `
          <ol class="list-decimal pl-5 space-y-1 text-[11px] text-slate-800 dark:text-emerald-100/95">
            ${p.passos.map(st => `<li>${escapeHtml(st)}</li>`).join('')}
          </ol>
        ` : ''}
        ${p.comando_validacao ? `
          <div>
            <span class="text-[10px] font-bold uppercase text-slate-500 dark:text-emerald-300">💻 Comando / Verificação Pós-Correção:</span>
            <code class="block mt-1 px-2.5 py-1.5 rounded-lg bg-slate-900 text-emerald-300 font-mono text-[10px] overflow-x-auto">${escapeHtml(p.comando_validacao)}</code>
          </div>
        ` : ''}
      </div>
    `).join('');

  box.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-violet-100 dark:border-violet-900/60 pb-3">
      <div>
        <div class="flex flex-wrap items-center gap-2">
          <h3 class="text-sm font-extrabold text-slate-900 dark:text-white">🛡️ Auto-Shield — Relatório &amp; Plano de Resolução: ${escapeHtml(t.nome)}</h3>
          <span class="px-2.5 py-0.5 rounded-full text-xs font-extrabold ${(t.ultimo_score ?? 100) >= 80 ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-800'}">Score ${t.ultimo_score ?? 100}/100</span>
        </div>
        <p class="text-[11px] text-slate-500 dark:text-violet-300/80">${escapeHtml(t.tipo_label || t.tipo)} • Alvo: <b>${escapeHtml(t.alvo)}</b> • ${t.ultima_execucao ? `Executado em ${formatarDataBR(t.ultima_execucao)}` : 'Ainda não executado'}</p>
      </div>
      <div class="flex items-center gap-1.5">
        <button type="button" onclick="copiarPlanoAutoShield()" class="px-3 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-bold">📋 Copiar Plano</button>
        <button type="button" onclick="fecharDetalheAutoShield()" class="px-2.5 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 text-[11px] font-bold">✕ Fechar</button>
      </div>
    </div>

    ${t.ultimo_resumo ? `<div class="p-2.5 rounded-xl bg-sky-50/80 dark:bg-sky-950/30 border border-sky-200 dark:border-sky-800 text-[11px] font-semibold text-sky-900 dark:text-sky-200">📊 ${escapeHtml(t.ultimo_resumo)}</div>` : ''}

    <div class="space-y-2">
      <div class="font-extrabold text-slate-900 dark:text-white">🔎 1. Itens Afetados &amp; Detalhes Encontrados (${itens.length})</div>
      ${itensHtml}
    </div>

    <div class="space-y-2 pt-2 border-t border-violet-100 dark:border-violet-900/60">
      <div class="font-extrabold text-slate-900 dark:text-white">🐞 2. Diagnóstico Detalhado das Falhas (${achados.length})</div>
      <div class="space-y-2">${achadosHtml}</div>
    </div>

    <div class="space-y-2 pt-2 border-t border-violet-100 dark:border-violet-900/60">
      <div class="font-extrabold text-emerald-800 dark:text-emerald-300">🛠️ 3. Plano de Resolução Passo a Passo (${plano.length} ação(ões))</div>
      <div class="space-y-2.5">${planoHtml}</div>
    </div>
  `;
  box.classList.remove('hidden');
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function copiarPlanoAutoShield() {
  const t = ultimaAutomacaoDetalhadaCyber;
  if (!t) return;
  const linhas = [
    `=== AUTO-SHIELD — RELATÓRIO E PLANO DE RESOLUÇÃO ===`,
    `Rotina: ${t.nome} (${t.tipo_label || t.tipo})`,
    `Alvo: ${t.alvo} | Score: ${t.ultimo_score ?? 100}/100 | Status: ${t.ultimo_status || '-'}`,
    `Resumo: ${t.ultimo_resumo || '-'}`,
    '',
    '--- ITENS ENCONTRADOS ---',
    ...(t.ultimos_itens_afetados || []).map((it, i) => `${i + 1}. [${it.status}] ${it.tipo} — ${it.nome}: ${it.detalhe}`),
    '',
    '--- PLANO DE RESOLUÇÃO PASSO A PASSO ---',
    ...(t.ultimo_plano_resolucao || []).flatMap(p => [
      `Prioridade #${p.prioridade} [${p.severidade} | SLA ${p.sla}]: ${p.titulo}`,
      `  Ação: ${p.o_que_fazer}`,
      ...(p.passos || []).map((st, idx) => `    ${idx + 1}. ${st}`),
      p.comando_validacao ? `  Validação: ${p.comando_validacao}` : '',
    ]).filter(Boolean),
  ];
  try {
    await navigator.clipboard.writeText(linhas.join('\n'));
    mostrarToast('Relatório e plano de resolução do Auto-Shield copiados!', 'sucesso');
  } catch (e) {
    mostrarToast('Não foi possível copiar automaticamente.', 'erro');
  }
}

async function carregarAutomacoesCyber() {
  const res = await apiFetch('/cyber/automacoes');
  if (!res.ok) return;
  cyberAutomacoesCache = await res.json();
  const box = document.getElementById('listaAutomacoesCyber');
  if (!box) return;

  if (!cyberAutomacoesCache.length) {
    box.innerHTML = '<p class="text-slate-400">Nenhuma automação defensiva criada ainda. Cadastre ao lado para buscar falhas continuamente.</p>';
    return;
  }

  const podeExec = temPermissao('executar_auditoria_rede') || temPermissao('gerenciar_auditoria_cyber');
  const podeExcluir = temPermissao('gerenciar_auditoria_cyber');

  box.innerHTML = cyberAutomacoesCache.map((t, idx) => {
    const stCls = t.ultimo_status === 'Protegido'
      ? 'bg-emerald-100 text-emerald-800'
      : (t.ultimo_status === 'Alerta' ? 'bg-amber-100 text-amber-800' : 'bg-violet-100 text-violet-800');
    const qtdPlano = (t.ultimo_plano_resolucao || []).length;
    return `
      <div class="p-3.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/80 dark:border-violet-800/70 space-y-2">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div class="font-extrabold text-xs text-slate-900 dark:text-white">${escapeHtml(t.nome)}</div>
            <div class="text-[11px] text-violet-700 dark:text-violet-300 font-semibold">${escapeHtml(t.tipo_label || t.tipo)} • Alvo: ${escapeHtml(t.alvo)} • ${escapeHtml(t.frequencia)}</div>
          </div>
          <span class="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold ${stCls}">${escapeHtml(t.ultimo_status || 'Ativa')} (${t.ultimo_score ?? 100}/100)</span>
        </div>
        ${t.ultimo_resumo ? `<div class="text-[11px] text-slate-600 dark:text-violet-200 bg-white/80 dark:bg-[#141024] p-2 rounded-lg border border-violet-100 dark:border-violet-900/50">${escapeHtml(t.ultimo_resumo)}</div>` : ''}
        <div class="flex flex-wrap items-center justify-between gap-2 pt-0.5">
          <span class="text-[10px] text-slate-400">${t.ultima_execucao ? `Última verificação: ${formatarDataBR(t.ultima_execucao)}` : 'Nunca executada'}</span>
          <div class="flex flex-wrap gap-1.5">
            ${t.ultima_execucao ? `<button type="button" onclick="abrirDetalheAutoShield(${idx})" class="px-2.5 py-1 rounded-lg bg-sky-600 hover:bg-sky-700 text-white text-[11px] font-bold">🔎 Ver Detalhes &amp; Plano${qtdPlano ? ` (${qtdPlano})` : ''}</button>` : ''}
            ${podeExec ? `<button type="button" onclick="executarAutomacaoCyber('${escapeHtml(t.id)}')" class="px-3 py-1 rounded-lg bg-violet-600 hover:bg-violet-700 text-white text-[11px] font-bold">▶️ Rodar Busca Agora</button>` : ''}
            ${podeExcluir ? `<button type="button" onclick="excluirAutomacaoCyber('${escapeHtml(t.id)}')" class="px-2 py-1 rounded-lg bg-rose-50 text-rose-600 text-[11px] font-bold">✕</button>` : ''}
          </div>
        </div>
      </div>
    `;
  }).join('');
}

async function criarAutomacaoCyber(event) {
  event.preventDefault();
  const payload = {
    nome: document.getElementById('aut_cyb_nome').value.trim(),
    tipo: document.getElementById('aut_cyb_tipo').value,
    alvo: document.getElementById('aut_cyb_alvo').value.trim() || 'Ambiente Interno',
    frequencia: document.getElementById('aut_cyb_freq').value,
    auto_registrar_achados: document.getElementById('aut_cyb_auto_achados').checked,
  };
  const res = await apiFetch('/cyber/automacoes', { method: 'POST', body: JSON.stringify(payload) });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao criar automação.'), 'erro');
    return;
  }
  event.target.reset();
  ajustarPlaceholderAlvoAutomacao();
  mostrarToast('Automação de segurança criada!', 'sucesso');
  await Promise.all([carregarAutomacoesCyber(), carregarResumoCyber()]);
}

async function executarAutomacaoCyber(id) {
  renderizarCyberBotsDock(true);
  try {
    const res = await apiFetch(`/cyber/automacoes/${encodeURIComponent(id)}/executar`, { method: 'POST' });
    if (!res.ok) {
      mostrarToast(await extrairErroResposta(res, 'Execução bloqueada ou inválida.'), 'erro');
      return;
    }
    const d = await res.json();
    mostrarToast(d.resumo || 'Busca automática de falhas concluída!', 'sucesso');
    if (d.automacao) {
      renderizarDetalheAutoShield(d.automacao);
    }
    await Promise.all([carregarAutomacoesCyber(), carregarAchadosCyber(), carregarResumoCyber()]);
  } finally {
    renderizarCyberBotsDock(false);
  }
}

async function excluirAutomacaoCyber(id) {
  const res = await apiFetch(`/cyber/automacoes/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (res.ok) await Promise.all([carregarAutomacoesCyber(), carregarResumoCyber()]);
}

function baixarScriptProtecaoCyber(tipo) {
  const mapa = {
    firewall_windows_ps1: 'sysfix_blindagem_windows.ps1',
    hardening_linux_ufw_sh: 'sysfix_hardening_linux.sh',
    tarefa_agendada_monitor_ps1: 'sysfix_monitor_diario.ps1',
  };
  baixarArquivoAutenticado(`/cyber/automacoes/script?tipo=${encodeURIComponent(tipo)}`, mapa[tipo] || 'script_defesa.txt');
}

// ==============================================================================
// FILA DE VULNERABILIDADES & CHECKLIST CIS / NIST / LGPD
// ==============================================================================

async function carregarAchadosCyber() {
  const res = await apiFetch('/cyber/achados');
  if (!res.ok) return;
  cyberAchadosCache = await res.json();
  renderizarAchadosCyber();
}

function renderizarAchadosCyber() {
  const box = document.getElementById('listaAchadosCyber');
  const kpiBox = document.getElementById('patchBotKpis');
  if (!box) return;
  const podeGerir = temPermissao('gerenciar_auditoria_cyber');

  const todos = Array.isArray(cyberAchadosCache) ? cyberAchadosCache : [];
  if (kpiBox) {
    const total = todos.length;
    const crit = todos.filter(a => a.severidade === 'Crítica' && a.status !== 'Resolvido').length;
    const altas = todos.filter(a => a.severidade === 'Alta' && a.status !== 'Resolvido').length;
    const mitig = todos.filter(a => a.status === 'Em Mitigação').length;
    const resolv = todos.filter(a => a.status === 'Resolvido').length;
    kpiBox.innerHTML = `
      <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800/70">
        <div class="text-[10px] font-bold text-slate-400 uppercase">Total</div>
        <div class="text-base font-extrabold text-slate-900 dark:text-white">${total}</div>
      </div>
      <div class="p-2.5 rounded-xl bg-rose-50/80 dark:bg-rose-950/30 border border-rose-200/80 dark:border-rose-900/60">
        <div class="text-[10px] font-bold text-rose-600 uppercase">Críticas</div>
        <div class="text-base font-extrabold text-rose-700 dark:text-rose-400">${crit}</div>
      </div>
      <div class="p-2.5 rounded-xl bg-orange-50/80 dark:bg-orange-950/30 border border-orange-200/80 dark:border-orange-900/60">
        <div class="text-[10px] font-bold text-orange-600 uppercase">Altas</div>
        <div class="text-base font-extrabold text-orange-700 dark:text-orange-400">${altas}</div>
      </div>
      <div class="p-2.5 rounded-xl bg-amber-50/80 dark:bg-amber-950/30 border border-amber-200/80 dark:border-amber-900/60">
        <div class="text-[10px] font-bold text-amber-700 uppercase">Em Mitigação</div>
        <div class="text-base font-extrabold text-amber-800 dark:text-amber-300">${mitig}</div>
      </div>
      <div class="p-2.5 rounded-xl bg-emerald-50/80 dark:bg-emerald-950/30 border border-emerald-200/80 dark:border-emerald-900/60">
        <div class="text-[10px] font-bold text-emerald-700 uppercase">Resolvidas</div>
        <div class="text-base font-extrabold text-emerald-700 dark:text-emerald-300">${resolv}</div>
      </div>
    `;
  }

  const busca = (document.getElementById('ach_filtro_busca')?.value || '').trim().toLowerCase();
  const fSev = document.getElementById('ach_filtro_sev')?.value || '';
  const fStatus = document.getElementById('ach_filtro_status')?.value || '';

  const filtrados = todos.filter(a => {
    if (fSev && a.severidade !== fSev) return false;
    if (fStatus && a.status !== fStatus) return false;
    if (busca) {
      const hay = [
        a.titulo, a.alvo, a.categoria, a.cve_cwe, a.owasp, a.cis_control,
        a.mitre_attack, a.evidencia, a.descricao_tecnica, a.recomendacao, a.responsavel, a.origem,
      ].join(' ').toLowerCase();
      if (!hay.includes(busca)) return false;
    }
    return true;
  });

  if (!filtrados.length) {
    box.innerHTML = '<p class="text-slate-400">Nenhuma vulnerabilidade encontrada para os filtros atuais.</p>';
    return;
  }

  box.innerHTML = filtrados.map(a => {
    const sevCls = a.severidade === 'Crítica'
      ? 'bg-rose-600 text-white'
      : (a.severidade === 'Alta'
        ? 'bg-orange-500 text-white'
        : (a.severidade === 'Média'
          ? 'bg-amber-400 text-slate-900'
          : (a.severidade === 'Baixa' ? 'bg-sky-100 text-sky-800' : 'bg-violet-100 text-violet-800')));
    const stCls = a.status === 'Resolvido'
      ? 'bg-emerald-100 text-emerald-800 border-emerald-200'
      : (a.status === 'Em Mitigação'
        ? 'bg-amber-100 text-amber-800 border-amber-200'
        : (a.status === 'Risco Aceito'
          ? 'bg-slate-200 text-slate-700 border-slate-300'
          : 'bg-rose-100 text-rose-800 border-rose-200'));
    const passos = Array.isArray(a.passos_remediacao) ? a.passos_remediacao : [];
    const safeId = escapeHtml(a.id);

    return `
      <div class="p-4 rounded-2xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/90 dark:border-violet-800/80 space-y-2.5">
        <div class="flex flex-wrap justify-between items-start gap-2">
          <div class="space-y-1 flex-1 min-w-[220px]">
            <div class="flex flex-wrap items-center gap-1.5">
              <span class="px-2 py-0.5 rounded text-[10px] font-extrabold ${sevCls}">${escapeHtml(a.severidade)}</span>
              ${a.cvss_score !== undefined && a.cvss_score !== null ? `<span class="px-2 py-0.5 rounded bg-slate-900 text-amber-300 text-[10px] font-mono font-bold">CVSS ${escapeHtml(String(a.cvss_score))}</span>` : ''}
              ${a.cve_cwe ? `<span class="px-2 py-0.5 rounded bg-violet-100 dark:bg-violet-900/70 text-violet-800 dark:text-violet-200 text-[10px] font-bold">${escapeHtml(a.cve_cwe)}</span>` : ''}
              <span class="px-2 py-0.5 rounded bg-white dark:bg-[#141024] border border-violet-200 dark:border-violet-700 text-[10px] font-semibold text-slate-600 dark:text-violet-200">⏱️ SLA: ${escapeHtml(a.sla_recomendado || '30 dias')}</span>
            </div>
            <div class="font-extrabold text-xs sm:text-sm text-slate-900 dark:text-white">${escapeHtml(a.titulo)}</div>
            <div class="text-[11px] text-slate-500 dark:text-violet-300/80 flex flex-wrap gap-x-3 gap-y-0.5">
              <span>📂 <b>${escapeHtml(a.categoria || 'Geral')}</b></span>
              <span>🎯 Alvo: <b>${escapeHtml(a.alvo || '-')}</b></span>
              <span>🛰️ Origem: <b>${escapeHtml(a.origem || 'Sistema')}</b></span>
              ${a.responsavel ? `<span>👤 Resp.: <b>${escapeHtml(a.responsavel)}</b></span>` : ''}
              <span>🕒 ${formatarDataBR(a.criado_em)}</span>
            </div>
          </div>
          <span class="px-2.5 py-1 rounded-full text-[10px] font-extrabold border ${stCls}">${escapeHtml(a.status)}</span>
        </div>

        <div class="grid sm:grid-cols-3 gap-1.5 text-[10px]">
          <div class="px-2.5 py-1.5 rounded-lg bg-white/90 dark:bg-[#141024] border border-violet-200/60 dark:border-violet-800/70">
            <span class="font-bold text-violet-700 dark:text-violet-300 block">OWASP / Norma</span>
            <span class="text-slate-700 dark:text-violet-100">${escapeHtml(a.owasp || '-')}</span>
          </div>
          <div class="px-2.5 py-1.5 rounded-lg bg-white/90 dark:bg-[#141024] border border-violet-200/60 dark:border-violet-800/70">
            <span class="font-bold text-emerald-700 dark:text-emerald-300 block">CIS Control</span>
            <span class="text-slate-700 dark:text-violet-100">${escapeHtml(a.cis_control || '-')}</span>
          </div>
          <div class="px-2.5 py-1.5 rounded-lg bg-white/90 dark:bg-[#141024] border border-violet-200/60 dark:border-violet-800/70">
            <span class="font-bold text-rose-700 dark:text-rose-300 block">MITRE ATT&amp;CK</span>
            <span class="text-slate-700 dark:text-violet-100">${escapeHtml(a.mitre_attack || '-')}</span>
          </div>
        </div>

        ${a.evidencia ? `
          <div class="p-2.5 rounded-xl bg-slate-900 text-emerald-300 font-mono text-[10px] break-all">
            <span class="text-slate-400 font-sans font-bold uppercase mr-1">Evidência:</span>${escapeHtml(a.evidencia)}
          </div>
        ` : ''}

        <details class="rounded-xl bg-white/90 dark:bg-[#141024] border border-violet-200/80 dark:border-violet-800/80 p-3 space-y-2.5">
          <summary class="cursor-pointer font-extrabold text-violet-700 dark:text-violet-300 text-[11px] select-none">
            🔎 Ver Dossiê Técnico Completo, Impacto, Passo a Passo &amp; Comando de Validação
          </summary>

          <div class="pt-2 space-y-2.5 border-t border-violet-100 dark:border-violet-900/60 text-[11px]">
            <div class="grid md:grid-cols-2 gap-2.5">
              <div class="p-2.5 rounded-lg bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/60 dark:border-violet-800/60">
                <div class="font-extrabold text-violet-900 dark:text-violet-200 mb-1">📘 Descrição Técnica &amp; Causa Raiz</div>
                <p class="text-slate-700 dark:text-violet-100 leading-relaxed">${escapeHtml(a.descricao_tecnica || '-')}</p>
              </div>
              <div class="p-2.5 rounded-lg bg-rose-50/70 dark:bg-rose-950/20 border border-rose-200/70 dark:border-rose-900/50">
                <div class="font-extrabold text-rose-800 dark:text-rose-300 mb-1">⚠️ Impacto no Negócio &amp; Segurança</div>
                <p class="text-slate-700 dark:text-rose-100/90 leading-relaxed">${escapeHtml(a.impacto || '-')}</p>
              </div>
            </div>

            ${a.recomendacao ? `
              <div class="p-2.5 rounded-lg bg-amber-50/70 dark:bg-amber-950/20 border border-amber-200/70 dark:border-amber-900/50">
                <span class="font-extrabold text-amber-800 dark:text-amber-300">💡 Recomendação Direta:</span>
                <span class="text-slate-700 dark:text-amber-100/90"> ${escapeHtml(a.recomendacao)}</span>
              </div>
            ` : ''}

            ${passos.length ? `
              <div class="p-2.5 rounded-lg bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200/70 dark:border-emerald-900/50 space-y-1">
                <div class="font-extrabold text-emerald-800 dark:text-emerald-300">🛠️ Plano de Remediação Passo a Passo (Patch-Bot)</div>
                <ol class="list-decimal pl-5 space-y-1 text-slate-700 dark:text-emerald-100/90">
                  ${passos.map(p => `<li>${escapeHtml(p)}</li>`).join('')}
                </ol>
              </div>
            ` : ''}

            ${a.comando_validacao ? `
              <div class="space-y-1">
                <div class="flex items-center justify-between gap-2">
                  <span class="text-[10px] font-bold uppercase text-slate-500 dark:text-violet-300">💻 Comando / Verificação Defensiva</span>
                  <button type="button" onclick="copiarTextoPatchBot('${safeId}', 'comando')" class="px-2 py-0.5 rounded bg-violet-100 dark:bg-violet-900/60 text-violet-800 dark:text-violet-200 text-[10px] font-bold">📋 Copiar Comando</button>
                </div>
                <code class="block px-3 py-2 rounded-lg bg-slate-900 text-emerald-300 font-mono text-[10px] overflow-x-auto">${escapeHtml(a.comando_validacao)}</code>
              </div>
            ` : ''}

            <div class="text-[10px] text-slate-500 dark:text-violet-300/80 flex flex-wrap gap-x-4 gap-y-1">
              <span><b>Vetor CVSS:</b> <span class="font-mono">${escapeHtml(a.cvss_vetor || '-')}</span></span>
              <span><b>Criado por:</b> ${escapeHtml(a.criado_por || 'Sistema')}</span>
              <span><b>Atualizado:</b> ${formatarDataBR(a.atualizado_em)}</span>
              ${a.auditoria_id ? `<span><b>ID Varredura:</b> <span class="font-mono">${escapeHtml(a.auditoria_id)}</span></span>` : ''}
            </div>

            ${podeGerir ? `
              <div class="pt-2 border-t border-violet-100 dark:border-violet-900/60 space-y-2">
                <div class="font-extrabold text-slate-800 dark:text-white text-[11px]">📝 Gestão da Correção (Responsável, SLA &amp; Notas de Patch)</div>
                <div class="grid sm:grid-cols-2 gap-2">
                  <input type="text" id="ach_edit_resp_${safeId}" value="${escapeHtml(a.responsavel || '')}" placeholder="Responsável pela correção" class="px-2.5 py-1.5 rounded-lg border border-violet-200 dark:border-violet-800 bg-white dark:bg-[#1C1633] text-[11px] outline-none">
                  <input type="text" id="ach_edit_prazo_${safeId}" value="${escapeHtml(a.prazo_sla || a.sla_recomendado || '')}" placeholder="Prazo / SLA" class="px-2.5 py-1.5 rounded-lg border border-violet-200 dark:border-violet-800 bg-white dark:bg-[#1C1633] text-[11px] outline-none">
                </div>
                <textarea id="ach_edit_notas_${safeId}" rows="2" placeholder="Registre aqui o que foi feito no patch, número da O.S., evidência pós-correção..." class="w-full px-2.5 py-1.5 rounded-lg border border-violet-200 dark:border-violet-800 bg-white dark:bg-[#1C1633] text-[11px] outline-none resize-none">${escapeHtml(a.notas_remediacao || '')}</textarea>
                <button type="button" onclick="salvarDetalhesAchadoCyber('${safeId}')" class="px-3 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-700 text-white text-[11px] font-bold">💾 Salvar Responsável &amp; Notas</button>
              </div>
            ` : (a.notas_remediacao ? `<div class="p-2 rounded-lg bg-slate-50 dark:bg-[#1C1633] text-[11px]"><b>Notas de Patch:</b> ${escapeHtml(a.notas_remediacao)}</div>` : '')}
          </div>
        </details>

        <div class="flex flex-wrap items-center justify-between gap-2 pt-1">
          <button type="button" onclick="copiarTextoPatchBot('${safeId}', 'dossie')" class="px-2.5 py-1 rounded-lg bg-white dark:bg-[#141024] border border-violet-200 dark:border-violet-700 text-violet-700 dark:text-violet-200 text-[10px] font-bold">📋 Copiar Dossiê</button>
          ${podeGerir ? `
            <div class="flex flex-wrap gap-1.5">
              <button onclick="atualizarStatusAchadoCyber('${safeId}', 'Aberto')" class="px-2 py-1 rounded-lg bg-rose-50 text-rose-700 text-[10px] font-bold border border-rose-200">Aberto</button>
              <button onclick="atualizarStatusAchadoCyber('${safeId}', 'Em Mitigação')" class="px-2 py-1 rounded-lg bg-amber-50 text-amber-800 text-[10px] font-bold border border-amber-200">Em Mitigação</button>
              <button onclick="atualizarStatusAchadoCyber('${safeId}', 'Resolvido')" class="px-2 py-1 rounded-lg bg-emerald-50 text-emerald-700 text-[10px] font-bold border border-emerald-200">✓ Resolvido</button>
              <button onclick="atualizarStatusAchadoCyber('${safeId}', 'Risco Aceito')" class="px-2 py-1 rounded-lg bg-slate-100 text-slate-700 text-[10px] font-bold border border-slate-200">Risco Aceito</button>
              <button onclick="excluirAchadoCyber('${safeId}')" class="px-2 py-1 rounded-lg bg-rose-50 text-rose-600 text-[10px] font-semibold">✕</button>
            </div>
          ` : ''}
        </div>
      </div>
    `;
  }).join('');
}

function formatarDossieAchadoTexto(a) {
  const passos = (Array.isArray(a.passos_remediacao) ? a.passos_remediacao : [])
    .map((p, i) => `  ${i + 1}. ${p}`).join('\n');
  return [
    `=== DOSSIÊ PATCH-BOT (SYSFIX) ===`,
    `Título: ${a.titulo || '-'}`,
    `Severidade: ${a.severidade || '-'} | CVSS: ${a.cvss_score ?? '-'} (${a.cvss_vetor || '-'})`,
    `Status: ${a.status || '-'} | SLA: ${a.sla_recomendado || '-'}`,
    `Alvo: ${a.alvo || '-'} | Categoria: ${a.categoria || '-'} | Origem: ${a.origem || '-'}`,
    `CWE/CVE: ${a.cve_cwe || '-'}`,
    `OWASP: ${a.owasp || '-'}`,
    `CIS Control: ${a.cis_control || '-'}`,
    `MITRE ATT&CK: ${a.mitre_attack || '-'}`,
    `Responsável: ${a.responsavel || 'Não atribuído'}`,
    `Evidência: ${a.evidencia || '-'}`,
    `Descrição Técnica: ${a.descricao_tecnica || '-'}`,
    `Impacto: ${a.impacto || '-'}`,
    `Recomendação: ${a.recomendacao || '-'}`,
    `Passo a Passo de Remediação:\n${passos || '  -'}`,
    `Comando de Validação: ${a.comando_validacao || '-'}`,
    a.notas_remediacao ? `Notas de Patch: ${a.notas_remediacao}` : '',
  ].filter(Boolean).join('\n');
}

async function copiarTextoPatchBot(id, modo) {
  const a = (cyberAchadosCache || []).find(x => x.id === id);
  if (!a) return;
  const txt = modo === 'comando' ? (a.comando_validacao || '') : formatarDossieAchadoTexto(a);
  try {
    await navigator.clipboard.writeText(txt);
    mostrarToast(modo === 'comando' ? 'Comando copiado!' : 'Dossiê completo do achado copiado!', 'sucesso');
  } catch (e) {
    mostrarToast('Não foi possível copiar automaticamente.', 'erro');
  }
}

async function copiarTodosAchadosPatchBot() {
  const todos = Array.isArray(cyberAchadosCache) ? cyberAchadosCache : [];
  if (!todos.length) {
    mostrarToast('Nenhum achado na fila para copiar.', 'info');
    return;
  }
  const txt = todos.map(formatarDossieAchadoTexto).join('\n\n----------------------------------------\n\n');
  try {
    await navigator.clipboard.writeText(txt);
    mostrarToast(`Relatório completo com ${todos.length} achado(s) copiado!`, 'sucesso');
  } catch (e) {
    mostrarToast('Não foi possível copiar automaticamente.', 'erro');
  }
}

async function salvarDetalhesAchadoCyber(id) {
  const responsavel = document.getElementById(`ach_edit_resp_${id}`)?.value?.trim() || '';
  const prazo_sla = document.getElementById(`ach_edit_prazo_${id}`)?.value?.trim() || '';
  const notas_remediacao = document.getElementById(`ach_edit_notas_${id}`)?.value?.trim() || '';
  const res = await apiFetch(`/cyber/achados/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify({ responsavel, prazo_sla, notas_remediacao }),
  });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao salvar detalhes do achado.'), 'erro');
    return;
  }
  mostrarToast('Detalhes e notas de correção salvos!', 'sucesso');
  await carregarAchadosCyber();
}

async function criarAchadoCyber(event) {
  event.preventDefault();
  const payload = {
    titulo: document.getElementById('ach_titulo').value.trim(),
    severidade: document.getElementById('ach_sev').value,
    categoria: document.getElementById('ach_cat').value.trim(),
    alvo: document.getElementById('ach_alvo').value.trim(),
    cve_cwe: document.getElementById('ach_cve_cwe')?.value.trim() || '',
    responsavel: document.getElementById('ach_resp')?.value.trim() || '',
    prazo_sla: document.getElementById('ach_prazo')?.value.trim() || '',
    evidencia: document.getElementById('ach_evidencia')?.value.trim() || '',
    impacto: document.getElementById('ach_impacto')?.value.trim() || '',
    recomendacao: document.getElementById('ach_rec').value.trim(),
    origem: 'Registro Manual',
  };
  const res = await apiFetch('/cyber/achados', { method: 'POST', body: JSON.stringify(payload) });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao registrar achado.'), 'erro');
    return;
  }
  event.target.reset();
  mostrarToast('Achado registrado e enriquecido pelo Patch-Bot!', 'sucesso');
  await Promise.all([carregarAchadosCyber(), carregarResumoCyber()]);
}

async function atualizarStatusAchadoCyber(id, status) {
  const res = await apiFetch(`/cyber/achados/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  });
  if (res.ok) await Promise.all([carregarAchadosCyber(), carregarResumoCyber()]);
}

async function excluirAchadoCyber(id) {
  const res = await apiFetch(`/cyber/achados/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (res.ok) await Promise.all([carregarAchadosCyber(), carregarResumoCyber()]);
}

async function carregarChecklistCyber() {
  const res = await apiFetch('/cyber/checklist');
  if (!res.ok) return;
  cyberChecklistCache = await res.json();
  const box = document.getElementById('listaChecklistCyber');
  if (!box) return;
  const podeGerir = temPermissao('gerenciar_auditoria_cyber');

  box.innerHTML = cyberChecklistCache.map((c, idx) => `
    <div class="p-3 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/80 dark:border-violet-800/70 flex flex-wrap justify-between items-center gap-2 text-xs">
      <div class="flex-1 min-w-[240px]">
        <span class="px-2 py-0.5 rounded bg-violet-100 dark:bg-violet-900/60 text-violet-700 dark:text-violet-200 text-[10px] font-bold">${escapeHtml(c.framework)}</span>
        <div class="font-semibold text-slate-900 dark:text-white mt-1">${escapeHtml(c.controle)}</div>
      </div>
      <select ${podeGerir ? '' : 'disabled'} onchange="atualizarItemChecklistCyber(${idx}, this.value)" class="px-2.5 py-1.5 rounded-lg border border-violet-200 dark:border-violet-800 bg-white dark:bg-[#141024] text-xs font-semibold outline-none">
        ${['Pendente', 'Parcial', 'Conforme', 'Não Aplicável'].map(st => `<option value="${st}" ${c.status === st ? 'selected' : ''}>${st}</option>`).join('')}
      </select>
    </div>
  `).join('');
}

async function atualizarItemChecklistCyber(idx, status) {
  if (!cyberChecklistCache[idx]) return;
  cyberChecklistCache[idx].status = status;
  const res = await apiFetch('/cyber/checklist', {
    method: 'PUT',
    body: JSON.stringify({ itens: cyberChecklistCache }),
  });
  if (res.ok) {
    mostrarToast('Controle de conformidade atualizado!', 'sucesso');
    await carregarResumoCyber();
  }
}

// ==============================================================================
// WIKI-CORE: NOTÍCIAS REAIS DO MUNDO CIBERNÉTICO SEPARADAS DOS INTERNOS
// ==============================================================================

function alternarWikiSecao(secao) {
  wikiSecaoAtual = secao === 'internos' ? 'internos' : 'noticias';
  document.getElementById('blocoWikiNoticiasReais')?.classList.toggle('hidden', wikiSecaoAtual !== 'noticias');
  document.getElementById('blocoWikiInternos')?.classList.toggle('hidden', wikiSecaoAtual !== 'internos');

  const act = 'px-3.5 py-2 rounded-xl font-extrabold bg-violet-600 text-white shadow-sm';
  const inact = 'px-3.5 py-2 rounded-xl font-bold bg-violet-50 dark:bg-[#1C1633] text-violet-800 dark:text-violet-200 border border-violet-200 dark:border-violet-700';
  if (typeof aplicarEstadoAbaBotao === 'function') {
    aplicarEstadoAbaBotao(document.getElementById('btnWikiSecao_noticias'), wikiSecaoAtual === 'noticias', act, inact);
    aplicarEstadoAbaBotao(document.getElementById('btnWikiSecao_internos'), wikiSecaoAtual === 'internos', act, inact);
  }
}

async function carregarConhecimentoCyber(forcarNoticias = false) {
  const busca = document.getElementById('kb_busca')?.value || '';
  const url = `/cyber/wiki?busca=${encodeURIComponent(busca)}${forcarNoticias ? '&atualizar_noticias=true' : ''}`;
  const res = await apiFetch(url);
  if (!res.ok) return;
  cyberWikiCache = await res.json();
  renderizarWikiSeparado();
}

function renderizarWikiSeparado() {
  const podeGerir = temPermissao('gerenciar_auditoria_cyber');
  const feed = cyberWikiCache.noticias_mundo_cyber || {};
  const noticias = Array.isArray(feed.itens) ? feed.itens : [];
  const internos = Array.isArray(cyberWikiCache.publicados_internos) ? cyberWikiCache.publicados_internos : [];
  const referencia = Array.isArray(cyberWikiCache.guias_referencia) ? cyberWikiCache.guias_referencia : [];

  const badge = document.getElementById('badgeStatusNoticiasCyber');
  if (badge) {
    badge.textContent = feed.ao_vivo
      ? `🟢 Feed Ao Vivo (${(feed.fontes_ativas || []).join(', ')})`
      : '🟡 Alertas Oficiais em Cache Local';
    badge.className = feed.ao_vivo
      ? 'px-2.5 py-1 rounded-full text-[10px] font-bold bg-emerald-50 text-emerald-700 border border-emerald-200'
      : 'px-2.5 py-1 rounded-full text-[10px] font-bold bg-amber-50 text-amber-800 border border-amber-200';
  }

  const boxNews = document.getElementById('listaNoticiasMundoCyber');
  if (boxNews) {
    boxNews.innerHTML = noticias.length === 0
      ? '<p class="text-slate-400 col-span-2">Nenhuma notícia encontrada para este filtro.</p>'
      : noticias.map((n, i) => `
        <article class="p-4 rounded-xl bg-violet-50/60 dark:bg-[#1C1633] border border-violet-200/80 dark:border-violet-800/70 flex flex-col justify-between gap-2.5">
          <div class="space-y-1.5">
            <div class="flex flex-wrap items-center justify-between gap-1.5">
              <span class="px-2 py-0.5 rounded bg-indigo-600 text-white text-[10px] font-extrabold">${escapeHtml(n.fonte || 'Cyber Feed')}</span>
              <span class="text-[10px] font-semibold text-slate-500 dark:text-violet-300">${escapeHtml(n.categoria || '')} ${n.data ? '• ' + escapeHtml(n.data) : ''}</span>
            </div>
            <h4 class="text-xs font-extrabold text-slate-900 dark:text-white leading-snug">${escapeHtml(n.titulo)}</h4>
            <p class="text-[11px] text-slate-600 dark:text-violet-200/90 leading-relaxed">${escapeHtml(n.resumo || '')}</p>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-violet-200/60 dark:border-violet-800/60">
            ${n.url ? `<a href="${escapeHtml(n.url)}" target="_blank" rel="noopener noreferrer" class="text-[11px] font-extrabold text-violet-700 dark:text-violet-300 hover:underline">Ler notícia oficial ↗</a>` : '<span></span>'}
            ${podeGerir ? `<button type="button" onclick="transformarNoticiaEmAchado(${i})" class="px-2.5 py-1 rounded-lg bg-white dark:bg-[#141024] border border-violet-200 dark:border-violet-700 text-[10px] font-bold text-violet-800 dark:text-violet-200 hover:bg-violet-100">➕ Virar Tarefa Interna</button>` : ''}
          </div>
        </article>
      `).join('');
  }

  const cntInt = document.getElementById('contadorInternosWiki');
  if (cntInt) cntInt.textContent = `${internos.length} publicado${internos.length === 1 ? '' : 's'}`;

  const boxInt = document.getElementById('listaPlaybooksInternosCyber');
  if (boxInt) {
    boxInt.innerHTML = internos.length === 0
      ? '<p class="text-slate-400">Nenhum playbook interno publicado pela sua equipe ainda. Use o formulário ao lado para criar o primeiro!</p>'
      : internos.map(art => `
        <article class="p-4 rounded-xl bg-emerald-50/50 dark:bg-[#1C1633] border border-emerald-200/80 dark:border-violet-800 space-y-2">
          <div class="flex flex-wrap justify-between items-start gap-2">
            <div>
              <span class="px-2 py-0.5 rounded bg-emerald-600 text-white text-[10px] font-bold">🏢 Interno • ${escapeHtml(art.categoria)}</span>
              <span class="text-[10px] text-slate-500 dark:text-violet-300 ml-1">Por ${escapeHtml(art.criado_por || 'Equipe')} (${escapeHtml(art.atualizado_em || '')})</span>
              <h4 class="text-sm font-extrabold text-slate-900 dark:text-white mt-1">${escapeHtml(art.titulo)}</h4>
              <p class="text-[11px] text-slate-500 dark:text-violet-300/80">${escapeHtml(art.resumo || '')}</p>
            </div>
            ${podeGerir ? `<button onclick="excluirArtigoKbCyber('${escapeHtml(art.id)}')" class="px-2 py-1 rounded bg-rose-50 text-rose-600 text-[10px] font-bold">✕</button>` : ''}
          </div>
          <pre class="whitespace-pre-wrap font-sans text-xs bg-white dark:bg-[#141024] p-3 rounded-lg border border-violet-100 dark:border-violet-900/60 text-slate-700 dark:text-violet-100">${escapeHtml(art.conteudo)}</pre>
        </article>
      `).join('');
  }

  const boxRef = document.getElementById('listaConhecimentoCyber');
  if (boxRef) {
    boxRef.innerHTML = referencia.map(art => `
      <article class="p-4 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/80 dark:border-violet-800/70 space-y-2">
        <div>
          <span class="px-2 py-0.5 rounded bg-violet-600 text-white text-[10px] font-bold">${escapeHtml(art.categoria)}</span>
          <span class="px-2 py-0.5 rounded bg-white dark:bg-[#141024] border border-violet-200 dark:border-violet-700 text-[10px] font-semibold ml-1">${escapeHtml(art.nivel)}</span>
          <h4 class="text-sm font-extrabold text-slate-900 dark:text-white mt-1.5">${escapeHtml(art.titulo)}</h4>
          <p class="text-[11px] text-slate-500 dark:text-violet-300/80">${escapeHtml(art.resumo)}</p>
        </div>
        <pre class="whitespace-pre-wrap font-sans text-xs bg-white/80 dark:bg-[#141024] p-3 rounded-lg border border-violet-100 dark:border-violet-900/60 text-slate-700 dark:text-violet-100">${escapeHtml(art.conteudo)}</pre>
      </article>
    `).join('');
  }
}

async function transformarNoticiaEmAchado(idx) {
  const itens = cyberWikiCache?.noticias_mundo_cyber?.itens || [];
  const n = itens[idx];
  if (!n) return;
  const res = await apiFetch('/cyber/achados', {
    method: 'POST',
    body: JSON.stringify({
      titulo: `[Radar Cyber] ${n.titulo}`.slice(0, 175),
      severidade: n.destaque === 'Crítica' ? 'Crítica' : 'Alta',
      categoria: `Threat Intel (${n.fonte || 'Externo'})`,
      alvo: 'Verificar Parque / Rede',
      recomendacao: `${n.resumo || ''} Fonte: ${n.url || n.fonte || ''}`.slice(0, 580),
    }),
  });
  if (res.ok) {
    mostrarToast('Notícia convertida em tarefa na fila de Vulnerabilidades!', 'sucesso');
    await Promise.all([carregarAchadosCyber(), carregarResumoCyber()]);
  }
}

async function criarArtigoKbCyber(event) {
  event.preventDefault();
  const payload = {
    titulo: document.getElementById('kb_titulo').value.trim(),
    categoria: document.getElementById('kb_cat').value.trim(),
    resumo: document.getElementById('kb_resumo').value.trim(),
    conteudo: document.getElementById('kb_conteudo').value.trim(),
    tags: document.getElementById('kb_tags').value.trim(),
  };
  const res = await apiFetch('/cyber/conhecimento', { method: 'POST', body: JSON.stringify(payload) });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao publicar guia interno.'), 'erro');
    return;
  }
  event.target.reset();
  mostrarToast('Playbook publicado na área interna da empresa!', 'sucesso');
  await carregarConhecimentoCyber(false);
}

async function excluirArtigoKbCyber(id) {
  const res = await apiFetch(`/cyber/conhecimento/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (res.ok) await carregarConhecimentoCyber(false);
}

function baixarRelatorioCyberPdf() {
  abrirPdfAutenticado('/cyber/relatorio/pdf', 'Erro ao gerar relatório PDF de Cibersegurança.');
}

// ==============================================================================
// SEARCH-BOT — GOOGLE CUSTOM SEARCH JSON API (OSINT & ANÁLISE WEB)
// ==============================================================================

let searchBotHistoricoCache = [];
let searchBotResultadoAtual = null;

function alternarPainelConfigGoogleApi() {
  const el = document.getElementById('painelConfigGoogleApi');
  if (el) el.classList.toggle('hidden');
  alternarProvedorSearchBot();
}

function alternarProvedorSearchBot() {
  const prov = document.getElementById('sb_cfg_provider')?.value || 'serper';
  const cxBox = document.getElementById('sb_cfg_cx_box');
  const guia = document.getElementById('sb_cfg_guia');
  if (cxBox) cxBox.classList.toggle('hidden', prov !== 'google_cse');
  if (!guia) return;
  if (prov === 'serper') {
    guia.innerHTML = `
      <div class="font-bold text-slate-800 dark:text-white">⚡ Como ativar com Serper.dev em 30 segundos (Recomendado — 2.500 buscas Google grátis, sem cartão):</div>
      <div>1. Crie sua conta gratuita em <a href="https://serper.dev/" target="_blank" rel="noopener" class="text-cyan-700 dark:text-cyan-300 underline font-semibold">serper.dev</a> (pode entrar com sua conta Google).</div>
      <div>2. No painel do Serper, clique em <strong>API Key</strong> e copie a chave.</div>
      <div>3. Cole no campo <strong>API Key</strong> acima e clique em <strong>💾 Salvar</strong> (ou defina <code>SERPER_API_KEY</code> no servidor).</div>
    `;
  } else if (prov === 'serpapi') {
    guia.innerHTML = `
      <div class="font-bold text-slate-800 dark:text-white">🔎 Como ativar com SerpAPI (Google Search oficial):</div>
      <div>1. Crie sua conta gratuita em <a href="https://serpapi.com/" target="_blank" rel="noopener" class="text-cyan-700 dark:text-cyan-300 underline font-semibold">serpapi.com</a>.</div>
      <div>2. Copie sua <strong>Private API Key</strong> no Dashboard da SerpAPI.</div>
      <div>3. Cole no campo <strong>API Key</strong> acima e clique em <strong>💾 Salvar</strong> (ou defina <code>SERPAPI_API_KEY</code> no servidor).</div>
    `;
  } else {
    guia.innerHTML = `
      <div class="font-bold text-slate-800 dark:text-white">🌐 Google Custom Search JSON API (somente projetos Google Cloud legados):</div>
      <div>Informe sua <strong>API Key</strong> e o <strong>Search Engine ID (CX)</strong>. Nota: projetos novos do Google Cloud não têm mais acesso a esta API legada — prefira <strong>Serper.dev</strong> ou <strong>SerpAPI</strong>.</div>
    `;
  }
}

async function carregarSearchBotConfig() {
  try {
    const res = await apiFetch('/cyber/pesquisa/config');
    if (!res.ok) return;
    const data = await res.json();
    const badge = document.getElementById('badgeGoogleApiStatus');
    const info = document.getElementById('infoOrigemGoogleApi');
    const provSel = document.getElementById('sb_cfg_provider');
    if (provSel && data.provider) {
      provSel.value = data.provider;
      alternarProvedorSearchBot();
    }
    if (badge) {
      if (data.configurado) {
        const nomeProv = data.provider_nome || 'Google API';
        badge.textContent = data.origem === 'env' ? `🟢 ${nomeProv} (Servidor)` : `🟢 ${nomeProv} Conectada`;
        badge.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300';
      } else {
        badge.textContent = '🟡 API não configurada (Modo Construtor)';
        badge.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300';
      }
    }
    if (info) {
      if (data.configurado) {
        const cxTxt = data.cx_preview ? ` • CX: ${data.cx_preview}` : '';
        info.textContent = `Ativo: ${data.provider_nome || data.provider} (${data.origem === 'env' ? 'Variável de ambiente' : 'Configuração da empresa'}) • Chave: ${data.api_key_preview || '****'}${cxTxt}.`;
      } else {
        info.textContent = 'Escolha Serper.dev (recomendado, 2.500 buscas Google grátis), SerpAPI ou Google Custom Search (Legado).';
      }
    }
    searchBotHistoricoCache = Array.isArray(data.historico) ? data.historico : [];
    renderizarHistoricoSearchBot();
    atualizarPreviewQueryGoogle();
  } catch (e) {
    console.warn('Falha ao carregar config Search-Bot:', e);
  }
}

async function salvarConfigGoogleApi(limpar = false) {
  const provider = document.getElementById('sb_cfg_provider')?.value || 'serper';
  const apiKey = document.getElementById('sb_cfg_api_key')?.value?.trim() || '';
  const cx = document.getElementById('sb_cfg_cx')?.value?.trim() || '';
  if (!limpar && !apiKey) {
    mostrarToast('Informe a API Key do provedor selecionado.', 'erro');
    return;
  }
  if (!limpar && provider === 'google_cse' && !cx) {
    mostrarToast('Para Google Custom Search (Legado), informe também o Search Engine ID (CX).', 'erro');
    return;
  }
  const res = await apiFetch('/cyber/pesquisa/config', {
    method: 'PUT',
    body: JSON.stringify({ provider, api_key: apiKey, cx, limpar }),
  });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao salvar configuração da API de busca.'), 'erro');
    return;
  }
  if (document.getElementById('sb_cfg_api_key')) document.getElementById('sb_cfg_api_key').value = '';
  if (document.getElementById('sb_cfg_cx')) document.getElementById('sb_cfg_cx').value = '';
  mostrarToast(limpar ? 'Credenciais removidas.' : 'API de busca conectada com sucesso!', 'sucesso');
  await carregarSearchBotConfig();
}

function _extrairDominioJs(raw) {
  const txt = String(raw || '').trim();
  if (!txt) return '';
  try {
    const u = txt.includes('://') ? new URL(txt) : new URL(`https://${txt}`);
    return (u.hostname || '').toLowerCase();
  } catch {
    return txt.split('/')[0].split('?')[0].toLowerCase().replace(/[^a-z0-9.\-*]/g, '');
  }
}

function atualizarPreviewQueryGoogle() {
  const previewEl = document.getElementById('sb_query_preview');
  if (!previewEl) return;
  const preset = document.getElementById('sb_preset')?.value || 'livre';
  const dominio = _extrairDominioJs(document.getElementById('sb_alvo')?.value || '');
  const termo = (document.getElementById('sb_termo')?.value || '').trim();
  const frase = (document.getElementById('sb_frase')?.value || '').trim().replace(/^"+|"+$/g, '');
  const inurl = (document.getElementById('sb_inurl')?.value || '').trim().replace(/^"+|"+$/g, '');
  const intitle = (document.getElementById('sb_intitle')?.value || '').trim().replace(/^"+|"+$/g, '');
  const intext = (document.getElementById('sb_intext')?.value || '').trim().replace(/^"+|"+$/g, '');
  const filetype = (document.getElementById('sb_filetype')?.value || '').trim().replace(/^\.+/, '').replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
  const excluir = (document.getElementById('sb_excluir')?.value || '').trim();
  const extra = (document.getElementById('sb_extra')?.value || '').trim();

  const partes = [];
  if (preset === 'subdominios' && dominio) {
    const base = dominio.startsWith('www.') ? dominio.slice(4) : dominio;
    partes.push(`site:*.${base}`, `-site:www.${base}`);
  } else if (preset === 'documentos_publicos') {
    if (dominio) partes.push(`site:${dominio}`);
    partes.push('(filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx OR filetype:csv)');
  } else if (preset === 'paineis_login') {
    if (dominio) partes.push(`site:${dominio}`);
    partes.push('(inurl:admin OR inurl:login OR inurl:portal OR inurl:dashboard OR intitle:"login")');
  } else if (preset === 'diretorios_abertos') {
    if (dominio) partes.push(`site:${dominio}`);
    partes.push('intitle:"index of"');
  } else if (preset === 'arquivos_config_backup') {
    if (dominio) partes.push(`site:${dominio}`);
    partes.push('(filetype:env OR filetype:bak OR filetype:sql OR filetype:log OR filetype:conf OR filetype:xml)');
  } else if (preset === 'apis_endpoints') {
    if (dominio) partes.push(`site:${dominio}`);
    partes.push('(inurl:api OR inurl:swagger OR inurl:graphql OR inurl:docs OR filetype:json)');
  } else if (preset === 'erros_tecnologias') {
    if (dominio) partes.push(`site:${dominio}`);
    partes.push('("Fatal error" OR "Warning:" OR "Stack trace" OR "powered by" OR "phpinfo")');
  } else if (preset === 'reputacao_mencoes') {
    if (dominio) partes.push(`"${dominio}"`, `-site:${dominio}`);
    partes.push('(vulnerabilidade OR CVE OR vazamento OR phishing OR status OR incidente)');
  } else if (dominio) {
    partes.push(`site:${dominio}`);
  }

  if (termo) partes.push(termo);
  if (frase) partes.push(`"${frase}"`);
  if (inurl) partes.push(inurl.includes(' ') ? `inurl:"${inurl}"` : `inurl:${inurl}`);
  if (intitle) partes.push(intitle.includes(' ') ? `intitle:"${intitle}"` : `intitle:${intitle}`);
  if (intext) partes.push(intext.includes(' ') ? `intext:"${intext}"` : `intext:${intext}`);
  if (filetype) partes.push(`filetype:${filetype}`);
  if (excluir) {
    excluir.split(/[\s,;]+/).forEach(tk => {
      const limpo = tk.trim().replace(/^-+/, '');
      if (limpo) partes.push(`-${limpo}`);
    });
  }
  if (extra) partes.push(extra);

  const q = partes.join(' ').replace(/\s+/g, ' ').trim();
  previewEl.textContent = q || 'Preencha um alvo ou argumento acima...';
}

async function copiarQueryGooglePreview() {
  const txt = document.getElementById('sb_query_preview')?.textContent || '';
  if (!txt || txt.startsWith('Preencha ')) return;
  try {
    await navigator.clipboard.writeText(txt);
    mostrarToast('Query Google copiada!', 'sucesso');
  } catch {
    mostrarToast('Não foi possível copiar automaticamente.', 'erro');
  }
}

function limparFormularioSearchBot() {
  const form = document.getElementById('formSearchBotGoogle');
  if (form) form.reset();
  atualizarPreviewQueryGoogle();
}

async function executarSearchBotGoogle(event, start = 1) {
  if (event) event.preventDefault();
  const payload = {
    preset: document.getElementById('sb_preset')?.value || 'livre',
    alvo: document.getElementById('sb_alvo')?.value?.trim() || '',
    termo: document.getElementById('sb_termo')?.value?.trim() || '',
    frase_exata: document.getElementById('sb_frase')?.value?.trim() || '',
    inurl: document.getElementById('sb_inurl')?.value?.trim() || '',
    intitle: document.getElementById('sb_intitle')?.value?.trim() || '',
    intext: document.getElementById('sb_intext')?.value?.trim() || '',
    filetype: document.getElementById('sb_filetype')?.value?.trim() || '',
    excluir: document.getElementById('sb_excluir')?.value?.trim() || '',
    extra_raw: document.getElementById('sb_extra')?.value?.trim() || '',
    periodo: document.getElementById('sb_periodo')?.value || '',
    quantidade: Number.parseInt(document.getElementById('sb_qtd')?.value || '10', 10) || 10,
    start: Number(start) || 1,
  };

  const btn = document.getElementById('btnExecutarSearchBot');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '🔎 Consultando Google API...';
  }
  renderizarCyberBotsDock(true);
  try {
    const res = await apiFetch('/cyber/pesquisa/executar', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      mostrarToast(await extrairErroResposta(res, 'Erro ao executar pesquisa no Search-Bot.'), 'erro');
      return;
    }
    const data = await res.json();
    const pesquisa = data.pesquisa;
    searchBotResultadoAtual = pesquisa;
    renderizarResultadoSearchBot(pesquisa);
    await carregarSearchBotConfig();
    mostrarToast(
      pesquisa.modo === 'google_api'
        ? `Search-Bot retornou ${pesquisa.quantidade_retornada} resultado(s) da Google API!`
        : 'Query Google montada! Veja os links e instruções no painel.',
      pesquisa.modo === 'erro_api' ? 'erro' : 'sucesso'
    );
  } catch (e) {
    console.error('Erro no Search-Bot:', e);
    mostrarToast('Falha de comunicação ao executar Search-Bot.', 'erro');
  } finally {
    renderizarCyberBotsDock(false);
    if (btn) {
      btn.disabled = false;
      btn.textContent = '🚀 Pesquisar via Google API';
    }
  }
}

function aplicarPresetSugeridoSearchBot(presetId, dominio) {
  const pEl = document.getElementById('sb_preset');
  const aEl = document.getElementById('sb_alvo');
  if (pEl) pEl.value = presetId;
  if (aEl && dominio) aEl.value = dominio;
  atualizarPreviewQueryGoogle();
  executarSearchBotGoogle(null, 1);
}

function renderizarHistoricoSearchBot() {
  const listEl = document.getElementById('sb_historico_lista');
  const countEl = document.getElementById('sb_historico_count');
  if (!listEl) return;
  if (countEl) countEl.textContent = `${searchBotHistoricoCache.length} registro(s)`;
  if (!searchBotHistoricoCache.length) {
    listEl.innerHTML = '<div class="text-[11px] text-slate-400">Nenhuma pesquisa realizada ainda.</div>';
    return;
  }
  listEl.innerHTML = searchBotHistoricoCache.map((h, idx) => `
    <div class="p-2.5 rounded-xl bg-violet-50/60 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800 hover:border-cyan-400 transition-all cursor-pointer flex items-start justify-between gap-2" onclick="abrirPesquisaHistoricoSearchBot(${idx})">
      <div class="min-w-0">
        <div class="font-bold text-[11px] text-slate-800 dark:text-white truncate">${escapeHtml(h.alvo || h.query)}</div>
        <div class="text-[10px] font-mono text-cyan-700 dark:text-cyan-300 truncate">${escapeHtml(h.query)}</div>
        <div class="text-[10px] text-slate-500 mt-0.5">${h.quantidade_retornada || 0} item(ns) • Exposição: <b>${escapeHtml(h.nivel_exposicao || 'Baixo')}</b></div>
      </div>
      <button type="button" onclick="event.stopPropagation(); excluirHistoricoSearchBot('${escapeHtml(h.id)}')" class="text-rose-500 hover:text-rose-700 text-xs font-bold shrink-0" title="Excluir">✕</button>
    </div>
  `).join('');
}

function abrirPesquisaHistoricoSearchBot(idx) {
  const item = searchBotHistoricoCache[idx];
  if (!item) return;
  searchBotResultadoAtual = item;
  renderizarResultadoSearchBot(item);
}

async function excluirHistoricoSearchBot(itemId) {
  const res = await apiFetch(`/cyber/pesquisa/historico/${encodeURIComponent(itemId)}`, { method: 'DELETE' });
  if (res.ok) {
    await carregarSearchBotConfig();
  }
}

function _badgeSevSearchBot(sev) {
  const s = String(sev || 'Informativa');
  if (s === 'Crítica') return 'bg-rose-600 text-white';
  if (s === 'Alta') return 'bg-orange-500 text-white';
  if (s === 'Média') return 'bg-amber-500 text-white';
  if (s === 'Baixa') return 'bg-sky-600 text-white';
  return 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300';
}

function renderizarResultadoSearchBot(p) {
  const box = document.getElementById('sb_resultados_box');
  if (!box || !p) return;

  const resultados = Array.isArray(p.resultados) ? p.resultados : [];
  const sugestoes = Array.isArray(p.consultas_sugeridas) ? p.consultas_sugeridas : [];
  const proxStart = (Number(p.start) || 1) + (Number(p.quantidade) || 10);

  const avisoHtml = p.aviso_api ? `
    <div class="p-3 rounded-xl ${p.modo === 'erro_api' ? 'bg-rose-50 dark:bg-rose-950/40 border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200' : 'bg-amber-50 dark:bg-amber-950/40 border-amber-200 dark:border-amber-800 text-amber-900 dark:text-amber-200'} border text-xs">
      <div class="font-bold mb-1">${p.modo === 'erro_api' ? '⚠️ Atenção na chamada da Google API' : 'ℹ️ Modo Construtor Assistido (Google API pendente)'}</div>
      <div>${escapeHtml(p.aviso_api)}</div>
    </div>
  ` : '';

  const cardsHtml = resultados.length ? resultados.map((r, i) => `
    <div class="p-3.5 rounded-xl bg-slate-50/90 dark:bg-[#1A1430] border border-violet-200/80 dark:border-violet-800 space-y-1.5 text-left">
      <div class="flex flex-wrap items-start justify-between gap-2">
        <div class="min-w-0 flex-1">
          <div class="flex items-center gap-2 flex-wrap">
            <span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${_badgeSevSearchBot(r.severidade)}">${escapeHtml(r.severidade)}</span>
            <span class="text-[10px] font-bold text-cyan-700 dark:text-cyan-300">${escapeHtml(r.categoria || 'Indexado')}</span>
          </div>
          <a href="${escapeHtml(r.link)}" target="_blank" rel="noopener noreferrer" class="block text-xs font-extrabold text-violet-700 dark:text-violet-300 hover:underline mt-1 break-all">
            ${escapeHtml(r.titulo || r.link)}
          </a>
          <div class="text-[10px] text-emerald-700 dark:text-emerald-400 font-mono break-all">${escapeHtml(r.link)}</div>
        </div>
        <button type="button" onclick="registrarAchadoDeSearchBot(${i})" class="px-2.5 py-1 rounded-lg bg-rose-50 dark:bg-rose-950/40 hover:bg-rose-100 text-rose-700 dark:text-rose-300 text-[10px] font-bold border border-rose-200 dark:border-rose-800 shrink-0">
          + Registrar Achado
        </button>
      </div>
      ${r.snippet ? `<p class="text-[11px] text-slate-600 dark:text-violet-200/90">${escapeHtml(r.snippet)}</p>` : ''}
      <div class="pt-1.5 border-t border-violet-100 dark:border-violet-900/60 text-[10px] text-slate-500 dark:text-violet-300/80 space-y-0.5">
        <div><strong>Diagnóstico:</strong> ${escapeHtml(r.diagnostico || '')}</div>
        <div><strong>Mitigação:</strong> ${escapeHtml(r.recomendacao || '')}</div>
      </div>
    </div>
  `).join('') : (p.modo === 'google_api' ? `
    <div class="p-6 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-900 text-center text-xs text-emerald-800 dark:text-emerald-200">
      ✅ Nenhum resultado retornado pelo Google para esta query — bom sinal se você estava buscando exposição de arquivos sensíveis ou diretórios abertos!
    </div>
  ` : '');

  const sugestoesHtml = sugestoes.length ? `
    <div class="pt-3 border-t border-violet-100 dark:border-violet-900/60 space-y-2 text-left">
      <div class="text-[11px] font-extrabold text-slate-700 dark:text-violet-200">⚡ Auditorias Google Recomendadas para <code>${escapeHtml(p.alvo)}</code></div>
      <div class="grid sm:grid-cols-2 gap-2">
        ${sugestoes.map(s => `
          <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800 flex items-center justify-between gap-2">
            <div class="min-w-0">
              <div class="text-[11px] font-bold text-slate-800 dark:text-white truncate">${escapeHtml(s.nome)}</div>
              <div class="text-[10px] font-mono text-slate-500 truncate">${escapeHtml(s.query)}</div>
            </div>
            <div class="flex items-center gap-1 shrink-0">
              <button type="button" onclick="aplicarPresetSugeridoSearchBot('${escapeHtml(s.id)}', '${escapeHtml(p.alvo)}')" class="px-2 py-1 rounded-lg bg-cyan-600 hover:bg-cyan-700 text-white text-[10px] font-bold">API</button>
              <a href="${escapeHtml(s.google_url)}" target="_blank" rel="noopener noreferrer" class="px-2 py-1 rounded-lg bg-white dark:bg-[#141024] border border-violet-200 dark:border-violet-700 text-[10px] font-bold text-violet-700 dark:text-violet-200">↗</a>
            </div>
          </div>
        `).join('')}
      </div>
    </div>
  ` : '';

  box.className = 'bg-white dark:bg-[#141024] p-5 rounded-2xl border border-violet-200/80 dark:border-violet-900/70 shadow-sm space-y-4 text-left';
  box.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-violet-100 dark:border-violet-900/60 pb-3">
      <div>
        <div class="text-xs font-extrabold text-slate-900 dark:text-white">Resultado da Pesquisa Google OSINT</div>
        <div class="text-[11px] font-mono text-cyan-700 dark:text-cyan-300 break-all mt-0.5">${escapeHtml(p.query)}</div>
      </div>
      <div class="flex flex-wrap items-center gap-1.5">
        <a href="${escapeHtml(p.google_url)}" target="_blank" rel="noopener noreferrer" class="px-2.5 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-700 text-white text-[11px] font-bold">
          🔎 Abrir no Google ↗
        </a>
        <button type="button" onclick="exportarRelatorioSearchBot('txt')" class="px-2.5 py-1.5 rounded-lg bg-slate-100 dark:bg-[#1C1633] hover:bg-slate-200 text-slate-700 dark:text-violet-200 text-[11px] font-bold">
          📄 .TXT
        </button>
        <button type="button" onclick="exportarRelatorioSearchBot('json')" class="px-2.5 py-1.5 rounded-lg bg-slate-100 dark:bg-[#1C1633] hover:bg-slate-200 text-slate-700 dark:text-violet-200 text-[11px] font-bold">
          💾 .JSON
        </button>
      </div>
    </div>

    <div class="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
      <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800">
        <div class="text-[10px] text-slate-500 font-bold uppercase">Estimado Google</div>
        <div class="text-base font-extrabold text-slate-900 dark:text-white">${Number(p.total_estimado || 0).toLocaleString('pt-BR')}</div>
      </div>
      <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800">
        <div class="text-[10px] text-slate-500 font-bold uppercase">Retornados</div>
        <div class="text-base font-extrabold text-cyan-600 dark:text-cyan-400">${resultados.length}</div>
      </div>
      <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800">
        <div class="text-[10px] text-slate-500 font-bold uppercase">Exposição</div>
        <div class="text-base font-extrabold ${p.nivel_exposicao === 'Crítico' || p.nivel_exposicao === 'Alto' ? 'text-rose-600' : 'text-emerald-600'}">${escapeHtml(p.nivel_exposicao || 'Baixo')}</div>
      </div>
      <div class="p-2.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800">
        <div class="text-[10px] text-slate-500 font-bold uppercase">Tempo API</div>
        <div class="text-base font-extrabold text-slate-900 dark:text-white">${p.tempo_busca_seg ? `${p.tempo_busca_seg}s` : '-'}</div>
      </div>
    </div>

    ${avisoHtml}
    <div class="space-y-2.5">${cardsHtml}</div>

    ${p.modo === 'google_api' && resultados.length >= (Number(p.quantidade) || 10) && proxStart <= 91 ? `
      <div class="flex justify-end">
        <button type="button" onclick="executarSearchBotGoogle(null, ${proxStart})" class="px-3 py-1.5 rounded-xl bg-cyan-600 hover:bg-cyan-700 text-white text-xs font-bold">
          Próxima página (a partir do #${proxStart}) →
        </button>
      </div>
    ` : ''}

    ${sugestoesHtml}
  `;
}

async function registrarAchadoDeSearchBot(idx) {
  if (!searchBotResultadoAtual || !Array.isArray(searchBotResultadoAtual.resultados)) return;
  const r = searchBotResultadoAtual.resultados[idx];
  if (!r) return;
  const payload = {
    titulo: `[OSINT Google] ${r.categoria || 'Exposição Web'}: ${(r.titulo || r.link).slice(0, 90)}`,
    severidade: r.severidade === 'Informativa' ? 'Baixa' : (r.severidade || 'Média'),
    categoria: 'OSINT / Exposição Pública',
    alvo: r.link || searchBotResultadoAtual.alvo || 'Web',
    descricao: `${r.diagnostico}\nURL encontrada: ${r.link}\nQuery: ${searchBotResultadoAtual.query}\nTrecho: ${r.snippet || '-'}`,
    recomendacao: r.recomendacao || 'Revisar exposição pública e aplicar X-Robots-Tag: noindex ou autenticação.',
  };
  const res = await apiFetch('/cyber/achados', { method: 'POST', body: JSON.stringify(payload) });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao registrar achado no Patch-Bot.'), 'erro');
    return;
  }
  mostrarToast('Achado registrado na fila de Vulnerabilidades (Patch-Bot)!', 'sucesso');
}

function exportarRelatorioSearchBot(formato = 'txt') {
  if (!searchBotResultadoAtual) return;
  const p = searchBotResultadoAtual;
  let conteudo = '';
  let mime = 'text/plain;charset=utf-8';
  let ext = 'txt';

  if (formato === 'json') {
    conteudo = JSON.stringify(p, null, 2);
    mime = 'application/json;charset=utf-8';
    ext = 'json';
  } else {
    const linhas = [
      '========================================================================',
      'SYSFIX — RELATÓRIO SEARCH-BOT (GOOGLE CUSTOM SEARCH API OSINT)',
      '========================================================================',
      `Data/Hora: ${p.criado_em || '-'}`,
      `Operador: ${p.actor || '-'}`,
      `Alvo/Domínio: ${p.alvo || '-'}`,
      `Query Google: ${p.query || '-'}`,
      `Link Oficial: ${p.google_url || '-'}`,
      `Modo: ${p.modo || '-'} | Estimado Google: ${p.total_estimado || 0} | Retornados: ${p.quantidade_retornada || 0}`,
      `Nível de Exposição: ${p.nivel_exposicao || 'Baixo'}`,
      '',
      '--- RESULTADOS ANALISADOS ---',
    ];
    (p.resultados || []).forEach((r, i) => {
      linhas.push(
        `\n[${i + 1}] (${r.severidade}) ${r.categoria}`,
        `Título: ${r.titulo}`,
        `Link: ${r.link}`,
        `Trecho: ${r.snippet || '-'}`,
        `Diagnóstico: ${r.diagnostico}`,
        `Mitigação: ${r.recomendacao}`
      );
    });
    conteudo = linhas.join('\n');
  }

  const blob = new Blob([conteudo], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `SearchBot_OSINT_${(p.alvo || 'pesquisa').replace(/[^a-zA-Z0-9._-]/g, '_')}.${ext}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

// ==============================================================================
// VERIFICADOR DE E-MAIL VERDADEIRO & MONITOR MUNDIAL DE VAZAMENTOS (HIBP)
// ==============================================================================

let hibpResultadoAtual = null;
let hibpFeedCacheJs = [];

function alternarModoSearchBot(modo) {
  const modos = ['google', 'osint', 'wayback', 'email', 'feed'];
  const actCls = 'px-2.5 py-1.5 text-[11px] font-bold rounded-lg bg-cyan-600 text-white';
  const inactCls = 'px-2.5 py-1.5 text-[11px] font-semibold rounded-lg text-slate-700 dark:text-violet-200';
  modos.forEach(m => {
    const sec = document.getElementById(`sbSecao_${m}`);
    const btn = document.getElementById(`btnSbModo_${m}`);
    if (sec) sec.classList.toggle('hidden', m !== modo);
    if (btn) btn.className = m === modo ? actCls : inactCls;
  });
  if (modo === 'email') {
    carregarConfigHibp();
  } else if (modo === 'feed') {
    carregarFeedVazamentosHibp(false);
  } else if (modo === 'osint') {
    carregarConfigHunter();
  }
}

function alternarPainelConfigHibp() {
  const el = document.getElementById('painelConfigHibp');
  if (el) el.classList.toggle('hidden');
}

async function carregarConfigHibp() {
  try {
    const res = await apiFetch('/cyber/vazamentos/config');
    if (!res.ok) return;
    const data = await res.json();
    const badge = document.getElementById('badgeHibpStatus');
    const info = document.getElementById('hibp_cfg_info');
    if (badge) {
      if (data.configurado) {
        badge.textContent = '🟢 HIBP API Key Ativa (Conta + Domínio + Feed)';
        badge.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300';
      } else {
        badge.textContent = '🟢 Feed Público HIBP + DNS Ativo (Chave opcional)';
        badge.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-cyan-100 text-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-300';
      }
    }
    if (info) {
      info.textContent = data.configurado
        ? `Chave HIBP configurada (${data.origem === 'env' ? 'Servidor' : 'Empresa'}): ${data.api_key_preview || '****'}`
        : 'Nenhuma chave privada configurada — verificação DNS (MX/SPF/DMARC), vazamentos de domínios/empresas e feed mundial já estão ativos gratuitamente.';
    }
  } catch (e) {
    console.warn('Erro ao carregar config HIBP:', e);
  }
}

async function salvarConfigHibp(limpar = false) {
  const apiKey = document.getElementById('hibp_cfg_key')?.value?.trim() || '';
  if (!limpar && !apiKey) {
    mostrarToast('Cole sua HIBP API Key para salvar.', 'erro');
    return;
  }
  const res = await apiFetch('/cyber/vazamentos/config', {
    method: 'PUT',
    body: JSON.stringify({ api_key: apiKey, limpar }),
  });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao salvar chave HIBP.'), 'erro');
    return;
  }
  if (document.getElementById('hibp_cfg_key')) document.getElementById('hibp_cfg_key').value = '';
  mostrarToast(limpar ? 'Chave HIBP removida.' : 'HIBP API Key salva com sucesso!', 'sucesso');
  await carregarConfigHibp();
}

async function executarVerificacaoEmailVazamentos(event) {
  if (event) event.preventDefault();
  const consulta = document.getElementById('hibp_consulta_input')?.value?.trim() || '';
  if (!consulta) return;
  const btn = document.getElementById('btnVerificarHibp');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '🔍 Verificando DNS & HIBP...';
  }
  renderizarCyberBotsDock(true);
  try {
    const res = await apiFetch('/cyber/vazamentos/verificar', {
      method: 'POST',
      body: JSON.stringify({ consulta }),
    });
    if (!res.ok) {
      mostrarToast(await extrairErroResposta(res, 'Erro ao verificar e-mail/vazamentos.'), 'erro');
      return;
    }
    const data = await res.json();
    hibpResultadoAtual = data;
    renderizarResultadoHibp(data);
    mostrarToast('Verificação de e-mail e vazamentos concluída!', 'sucesso');
  } catch (e) {
    console.error('Erro HIBP:', e);
    mostrarToast('Falha de comunicação ao verificar e-mail/vazamentos.', 'erro');
  } finally {
    renderizarCyberBotsDock(false);
    if (btn) {
      btn.disabled = false;
      btn.textContent = '🔍 Verificar E-mail & Vazamentos';
    }
  }
}

function renderizarResultadoHibp(d) {
  const box = document.getElementById('hibp_resultado_box');
  if (!box || !d) return;

  const val = d.validacao_email || {};
  const mxList = Array.isArray(val.mx_ativos) ? val.mx_ativos : [];
  const ehEmail = Boolean(d.eh_email || (d.consulta || '').includes('@'));
  const vazConta = Array.isArray(d.vazamentos_conta_email) ? d.vazamentos_conta_email : [];
  const vazDom = Array.isArray(d.vazamentos_dominio_empresa) ? d.vazamentos_dominio_empresa : [];
  const listaExibir = ehEmail ? vazConta : vazDom;

  const corConfiab = val.confiabilidade === 'Alta'
    ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300'
    : (val.confiabilidade === 'Inválido' || val.confiabilidade === 'Suspeito'
      ? 'bg-rose-100 text-rose-800 dark:bg-rose-950/60 dark:text-rose-300'
      : 'bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300');

  const corRisco = d.nivel_risco === 'Crítico' || d.nivel_risco === 'Alto'
    ? 'text-rose-600'
    : (d.nivel_risco === 'Médio' ? 'text-amber-600' : 'text-emerald-600');

  const cardsBreach = listaExibir.length ? listaExibir.map((b, i) => `
    <div class="p-4 rounded-xl bg-rose-50/50 dark:bg-[#1D1226] border border-rose-200 dark:border-rose-900/70 space-y-2 text-left">
      <div class="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div class="flex items-center gap-2 flex-wrap">
            <span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${_badgeSevSearchBot(b.severidade)}">${escapeHtml(b.severidade)}</span>
            <span class="text-xs font-extrabold text-slate-900 dark:text-white">${escapeHtml(b.titulo || b.nome)}</span>
            ${b.dominio ? `<span class="text-[10px] font-mono text-cyan-700 dark:text-cyan-300">${escapeHtml(b.dominio)}</span>` : ''}
            ${b.fonte ? `<span class="px-1.5 py-0.5 rounded bg-violet-100 dark:bg-violet-950 text-violet-700 dark:text-violet-300 text-[9px] font-bold">${escapeHtml(b.fonte)}</span>` : ''}
          </div>
          <div class="text-[11px] text-slate-500 dark:text-violet-300 mt-0.5">
            Data do incidente: <b>${escapeHtml(b.data_vazamento || '-')}</b> • Contas afetadas: <b>${Number(b.contas_afetadas || 0).toLocaleString('pt-BR')}</b>
          </div>
        </div>
        <button type="button" onclick="registrarAchadoDeHibp(${i})" class="px-2.5 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[10px] font-bold shrink-0">
          + Registrar Achado
        </button>
      </div>
      <p class="text-[11px] text-slate-600 dark:text-violet-200">${escapeHtml(b.descricao || '')}</p>
      <div class="flex flex-wrap gap-1">
        ${(b.dados_expostos || []).map(cl => `<span class="px-2 py-0.5 rounded-md bg-white dark:bg-[#141024] border border-rose-200 dark:border-rose-800 text-[10px] font-semibold text-rose-700 dark:text-rose-300">${escapeHtml(cl)}</span>`).join('')}
      </div>
    </div>
  `).join('') : `
    <div class="p-4 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-900 text-xs text-emerald-800 dark:text-emerald-200">
      ✅ Nenhum vazamento individual encontrado para <strong>${escapeHtml(d.consulta)}</strong> nas bases consultadas.
    </div>
  `;

  const blocoDomCorpHtml = (ehEmail && vazDom.length) ? `
    <div class="p-3.5 rounded-xl bg-amber-50/60 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-800 space-y-2">
      <div class="text-xs font-extrabold text-amber-900 dark:text-amber-200">
        🏢 Atenção: Vazamento(s) catalogado(s) no domínio corporativo <code>${escapeHtml(d.dominio)}</code> (${vazDom.length})
      </div>
      <div class="space-y-1.5">
        ${vazDom.map(b => `
          <div class="text-[11px] text-slate-700 dark:text-violet-200">
            • <strong>${escapeHtml(b.titulo || b.nome)}</strong> (${escapeHtml(b.data_vazamento || '-')}) — ${Number(b.contas_afetadas || 0).toLocaleString('pt-BR')} contas (${escapeHtml((b.dados_expostos || []).slice(0, 4).join(', '))})
          </div>
        `).join('')}
      </div>
    </div>
  ` : '';

  box.className = 'bg-white dark:bg-[#141024] p-5 rounded-2xl border border-violet-200/80 dark:border-violet-900/70 shadow-sm space-y-4 text-left';
  box.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-violet-100 dark:border-violet-900/60 pb-3">
      <div>
        <div class="text-xs font-extrabold text-slate-900 dark:text-white">Relatório de Verificação — ${escapeHtml(d.consulta)}</div>
        <div class="text-[11px] text-slate-500">Nível de Risco: <strong class="${corRisco}">${escapeHtml(d.nivel_risco || 'Baixo')}</strong> • Vazamentos encontrados: <strong>${Number(d.total_vazamentos || 0)}</strong></div>
      </div>
      <a href="${escapeHtml(d.hibp_url || 'https://haveibeenpwned.com/')}" target="_blank" rel="noopener noreferrer" class="px-3 py-1.5 rounded-xl bg-slate-900 dark:bg-violet-700 hover:opacity-90 text-white text-[11px] font-bold">
        🌐 Abrir no Have I Been Pwned ↗
      </a>
    </div>

    <!-- Validação Técnica de E-mail / Domínio -->
    <div class="p-4 rounded-xl bg-slate-50 dark:bg-[#1A1430] border border-violet-200/80 dark:border-violet-800 space-y-2">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span class="text-xs font-extrabold text-slate-900 dark:text-white">📬 Validação de Autenticidade (E-mail Verdadeiro / DNS)</span>
        <span class="px-2.5 py-0.5 rounded-full text-[10px] font-bold ${corConfiab}">${escapeHtml(val.veredito || 'Verificado')}</span>
      </div>
      <div class="grid sm:grid-cols-4 gap-2 text-[11px]">
        <div class="p-2 rounded-lg bg-white dark:bg-[#141024] border border-violet-100 dark:border-violet-900">
          <span class="text-slate-400 block text-[10px]">Servidores MX</span>
          <strong>${mxList.length ? `✅ ${mxList.length} ativo(s)` : '❌ Nenhum'}</strong>
        </div>
        <div class="p-2 rounded-lg bg-white dark:bg-[#141024] border border-violet-100 dark:border-violet-900">
          <span class="text-slate-400 block text-[10px]">SPF (Anti-Spoofing)</span>
          <strong>${val.spf_encontrado ? '✅ Configurado' : '⚠️ Ausente'}</strong>
        </div>
        <div class="p-2 rounded-lg bg-white dark:bg-[#141024] border border-violet-100 dark:border-violet-900">
          <span class="text-slate-400 block text-[10px]">DMARC</span>
          <strong>${val.dmarc_encontrado ? '✅ Configurado' : '⚠️ Ausente'}</strong>
        </div>
        <div class="p-2 rounded-lg bg-white dark:bg-[#141024] border border-violet-100 dark:border-violet-900">
          <span class="text-slate-400 block text-[10px]">E-mail Descartável</span>
          <strong>${val.descartavel ? '🚨 Sim (Temporário)' : '✅ Não'}</strong>
        </div>
      </div>
      ${mxList.length ? `<div class="text-[10px] font-mono text-slate-500 dark:text-violet-300">MX: ${escapeHtml(mxList.join(' | '))}</div>` : ''}
      ${(val.detalhes || []).map(dt => `<div class="text-[11px] text-slate-600 dark:text-violet-200">• ${escapeHtml(dt)}</div>`).join('')}
    </div>

    ${d.aviso_hibp ? `
      <div class="p-3 rounded-xl bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800 text-[11px] text-amber-900 dark:text-amber-200">
        ℹ️ ${escapeHtml(d.aviso_hibp)}
      </div>
    ` : ''}

    ${d.hunter_verifier && !d.hunter_verifier.erro ? `
      <div class="p-3.5 rounded-xl bg-indigo-50/70 dark:bg-[#17142C] border border-indigo-200 dark:border-indigo-800 space-y-1.5">
        <div class="flex items-center justify-between">
          <span class="text-xs font-extrabold text-indigo-900 dark:text-indigo-200">🎯 Hunter.io Email Verifier</span>
          <span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-indigo-600 text-white">Score: ${Number(d.hunter_verifier.score || 0)}/100 • ${escapeHtml(d.hunter_verifier.status || d.hunter_verifier.result || '')}</span>
        </div>
        <div class="text-[11px] text-slate-600 dark:text-violet-200">
          SMTP Ativo: <b>${d.hunter_verifier.smtp_check ? '✅ Sim' : '⚠️ Não'}</b> • MX: <b>${d.hunter_verifier.mx_records ? '✅ Sim' : '❌ Não'}</b> • Webmail: <b>${d.hunter_verifier.webmail ? 'Sim' : 'Corporativo'}</b> • Accept-All: <b>${d.hunter_verifier.accept_all ? 'Sim' : 'Não'}</b>
        </div>
      </div>
    ` : ''}

    ${Array.isArray(d.xposedornot_breaches) && d.xposedornot_breaches.length ? `
      <div class="p-3.5 rounded-xl bg-rose-50/70 dark:bg-[#221226] border border-rose-200 dark:border-rose-800 space-y-2">
        <div class="text-xs font-extrabold text-rose-800 dark:text-rose-200">
          🚨 XposedOrNot (Verificação Gratuita por E-mail) — ${d.xposedornot_breaches.length} incidente(s) encontrado(s)
        </div>
        <div class="flex flex-wrap gap-1.5">
          ${d.xposedornot_breaches.map(bn => `<span class="px-2 py-0.5 rounded-lg bg-rose-600 text-white text-[10px] font-bold">${escapeHtml(bn)}</span>`).join('')}
        </div>
      </div>
    ` : (d.xposedornot_status === 'limpo' ? `
      <div class="p-2.5 rounded-xl bg-emerald-50/60 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-900 text-[11px] text-emerald-800 dark:text-emerald-200">
        ✅ XposedOrNot (API Gratuita): Nenhum vazamento individual encontrado para este e-mail.
      </div>
    ` : '')}

    ${d.xposedornot_erro ? `
      <div class="p-2.5 rounded-xl bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800 text-[11px] text-amber-900 dark:text-amber-200">
        ⚠️ ${escapeHtml(d.xposedornot_erro)}
      </div>
    ` : ''}

    <div class="space-y-2.5">
      <div class="text-xs font-extrabold text-slate-900 dark:text-white">
        🚨 Vazamentos Detectados (${ehEmail ? 'Conta de E-mail Individual — XposedOrNot / HIBP' : 'Domínio / Empresa — HIBP'})
      </div>
      ${cardsBreach}
    </div>

    ${blocoDomCorpHtml}

    <div class="p-3.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200 dark:border-violet-800 space-y-1">
      <div class="text-[11px] font-extrabold text-violet-900 dark:text-violet-200">🛡️ Plano de Ação Recomendado</div>
      ${(d.recomendacoes || []).map(rec => `<div class="text-[11px] text-slate-700 dark:text-violet-200">• ${escapeHtml(rec)}</div>`).join('')}
    </div>
  `;
}

async function registrarAchadoDeHibp(idx) {
  if (!hibpResultadoAtual) return;
  const lista = (hibpResultadoAtual.vazamentos_conta_email || []).length
    ? hibpResultadoAtual.vazamentos_conta_email
    : (hibpResultadoAtual.vazamentos_dominio_empresa || []);
  const b = lista[idx];
  if (!b) return;
  const payload = {
    titulo: `[HIBP Vazamento] ${b.titulo || b.nome} (${hibpResultadoAtual.consulta})`,
    severidade: b.severidade || 'Alta',
    categoria: 'Vazamento de Dados / Credenciais',
    alvo: hibpResultadoAtual.consulta,
    descricao: `Incidente: ${b.titulo} (${b.data_vazamento})\nContas afetadas: ${Number(b.contas_afetadas || 0).toLocaleString('pt-BR')}\nDados expostos: ${(b.dados_expostos || []).join(', ')}\nResumo: ${b.descricao || '-'}`,
    recomendacao: 'Forçar troca imediata de senhas, ativar 2FA TOTP e orientar usuários contra phishing direcionado.',
  };
  const res = await apiFetch('/cyber/achados', { method: 'POST', body: JSON.stringify(payload) });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao registrar achado.'), 'erro');
    return;
  }
  mostrarToast('Vazamento registrado na fila de Vulnerabilidades (Patch-Bot)!', 'sucesso');
}

async function carregarFeedVazamentosHibp(forcar = false) {
  const badge = document.getElementById('hibp_feed_badge');
  const listEl = document.getElementById('hibp_feed_lista');
  if (badge) badge.textContent = 'Atualizando...';
  try {
    const res = await apiFetch(`/cyber/vazamentos/feed?forcar=${forcar ? 'true' : 'false'}&limite=100`);
    if (!res.ok) return;
    const data = await res.json();
    hibpFeedCacheJs = Array.isArray(data.itens) ? data.itens : [];

    if (badge) {
      badge.textContent = data.ao_vivo ? '🟢 Tempo Real (HIBP API v3)' : '🟡 Modo Contingência';
      badge.className = data.ao_vivo
        ? 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300'
        : 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300';
    }
    const fonteEl = document.getElementById('hibp_feed_fonte');
    if (fonteEl) fonteEl.textContent = `${data.fonte} • Atualizado em ${new Date(data.atualizado_em || Date.now()).toLocaleString('pt-BR')}`;

    const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    setTxt('hibp_kpi_total', Number(data.total_catalogados || 0).toLocaleString('pt-BR'));
    setTxt('hibp_kpi_contas', Number(data.total_contas_mundo || 0).toLocaleString('pt-BR'));
    setTxt('hibp_kpi_ano', Number(data.vazamentos_ano_atual || 0).toLocaleString('pt-BR'));

    filtrarFeedVazamentosHibp();
  } catch (e) {
    console.error('Erro ao carregar feed HIBP:', e);
    if (listEl) listEl.innerHTML = '<div class="col-span-2 text-center text-rose-500 p-4">Falha ao carregar o feed mundial de vazamentos.</div>';
  }
}

function filtrarFeedVazamentosHibp() {
  const listEl = document.getElementById('hibp_feed_lista');
  if (!listEl) return;
  const termo = (document.getElementById('hibp_feed_filtro')?.value || '').trim().toLowerCase();
  const filtrados = termo
    ? hibpFeedCacheJs.filter(b =>
        (b.titulo || '').toLowerCase().includes(termo) ||
        (b.dominio || '').toLowerCase().includes(termo) ||
        (b.descricao || '').toLowerCase().includes(termo) ||
        (b.dados_expostos || []).join(' ').toLowerCase().includes(termo)
      )
    : hibpFeedCacheJs;

  const kpiF = document.getElementById('hibp_kpi_filtrados');
  if (kpiF) kpiF.textContent = `${filtrados.length} incidente(s)`;

  if (!filtrados.length) {
    listEl.innerHTML = '<div class="col-span-2 p-6 text-center text-slate-400 bg-white dark:bg-[#141024] rounded-2xl border border-violet-200/70">Nenhum vazamento encontrado para esse filtro.</div>';
    return;
  }

  listEl.innerHTML = filtrados.slice(0, 60).map(b => `
    <div class="bg-white dark:bg-[#141024] p-4 rounded-2xl border border-violet-200/80 dark:border-violet-900/70 shadow-sm space-y-2 flex flex-col justify-between">
      <div class="space-y-1.5">
        <div class="flex items-start justify-between gap-2">
          <div>
            <div class="flex items-center gap-1.5 flex-wrap">
              <span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${_badgeSevSearchBot(b.severidade)}">${escapeHtml(b.severidade)}</span>
              <span class="text-xs font-extrabold text-slate-900 dark:text-white">${escapeHtml(b.titulo)}</span>
            </div>
            <div class="text-[10px] font-mono text-cyan-700 dark:text-cyan-300 mt-0.5">${escapeHtml(b.dominio || 'Domínio não informado')}</div>
          </div>
          <div class="text-right shrink-0">
            <div class="text-xs font-extrabold text-rose-600 dark:text-rose-400">${Number(b.contas_afetadas || 0).toLocaleString('pt-BR')}</div>
            <div class="text-[10px] text-slate-400">contas • ${escapeHtml(b.data_vazamento || '-')}</div>
          </div>
        </div>
        <p class="text-[11px] text-slate-600 dark:text-violet-200/90">${escapeHtml(b.descricao || '')}</p>
      </div>
      <div class="pt-2 border-t border-violet-100 dark:border-violet-900/60 flex flex-wrap items-center justify-between gap-2">
        <div class="flex flex-wrap gap-1">
          ${(b.dados_expostos || []).slice(0, 5).map(cl => `<span class="px-1.5 py-0.5 rounded bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 text-[10px] font-semibold">${escapeHtml(cl)}</span>`).join('')}
        </div>
        ${b.dominio ? `<button type="button" onclick="document.getElementById('hibp_consulta_input').value='${escapeHtml(b.dominio)}'; alternarModoSearchBot('email'); executarVerificacaoEmailVazamentos(null);" class="text-[10px] font-bold text-cyan-700 dark:text-cyan-300 hover:underline shrink-0">Auditar domínio →</button>` : ''}
      </div>
    </div>
  `).join('');
}

// ==============================================================================
// OSINT PASSIVO DE DOMÍNIO (ESTILO THEHARVESTER + HUNTER.IO API v2)
// ==============================================================================

let osintHarvesterAtual = null;

function alternarPainelConfigHunter() {
  const el = document.getElementById('painelConfigHunter');
  if (el) el.classList.toggle('hidden');
}

async function carregarConfigHunter() {
  try {
    const res = await apiFetch('/cyber/osint/hunter/config');
    if (!res.ok) return;
    const data = await res.json();
    const badge = document.getElementById('badgeHunterStatus');
    const info = document.getElementById('hunter_cfg_info');
    if (badge) {
      if (data.configurado) {
        badge.textContent = '🟢 crt.sh + DNS + Hunter.io Ativos';
        badge.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300';
      } else {
        badge.textContent = '🟡 crt.sh + DNS Ativos (Hunter.io opcional)';
        badge.className = 'px-2 py-0.5 rounded-full text-[10px] font-bold bg-indigo-100 text-indigo-800 dark:bg-indigo-950/60 dark:text-indigo-300';
      }
    }
    if (info) {
      info.textContent = data.configurado
        ? `Hunter.io conectada (${data.origem === 'env' ? 'Servidor' : 'Empresa'}): ${data.api_key_preview || '****'}`
        : 'Nenhuma chave Hunter.io salva — crt.sh e DNS completo já funcionam gratuitamente.';
    }
  } catch (e) {
    console.warn('Erro ao carregar config Hunter.io:', e);
  }
}

async function salvarConfigHunter(limpar = false) {
  const apiKey = document.getElementById('hunter_cfg_key')?.value?.trim() || '';
  if (!limpar && !apiKey) {
    mostrarToast('Cole sua Hunter.io API Key.', 'erro');
    return;
  }
  const res = await apiFetch('/cyber/osint/hunter/config', {
    method: 'PUT',
    body: JSON.stringify({ api_key: apiKey, limpar }),
  });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao salvar chave Hunter.io.'), 'erro');
    return;
  }
  if (document.getElementById('hunter_cfg_key')) document.getElementById('hunter_cfg_key').value = '';
  mostrarToast(limpar ? 'Chave Hunter.io removida.' : 'Hunter.io conectada com sucesso!', 'sucesso');
  await carregarConfigHunter();
}

async function executarOsintHarvester(event) {
  if (event) event.preventDefault();
  const dominio = document.getElementById('osint_dominio_input')?.value?.trim() || '';
  if (!dominio) return;
  const btn = document.getElementById('btnExecutarOsintHarvester');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '🕵️ Mapeando crt.sh + DNS + Hunter.io...';
  }
  renderizarCyberBotsDock(true);
  try {
    const res = await apiFetch('/cyber/osint/dominio', {
      method: 'POST',
      body: JSON.stringify({ dominio, usar_hunter: true }),
    });
    if (!res.ok) {
      mostrarToast(await extrairErroResposta(res, 'Erro ao executar OSINT de domínio.'), 'erro');
      return;
    }
    const data = await res.json();
    osintHarvesterAtual = data;
    renderizarResultadoOsintHarvester(data);
    mostrarToast(`OSINT concluído em ${data.dominio}: ${data.total_subdominios || 0} subdomínio(s) mapeado(s)!`, 'sucesso');
  } catch (e) {
    console.error('Erro OSINT Harvester:', e);
    mostrarToast('Falha de comunicação ao executar OSINT de domínio.', 'erro');
  } finally {
    renderizarCyberBotsDock(false);
    if (btn) {
      btn.disabled = false;
      btn.textContent = '🚀 Mapear Domínio (OSINT)';
    }
  }
}

function renderizarResultadoOsintHarvester(d) {
  const box = document.getElementById('osint_resultado_box');
  if (!box || !d) return;

  const subs = Array.isArray(d.subdominios) ? d.subdominios : [];
  const dns = d.dns || {};
  const hunter = d.hunter || {};
  const hEmails = Array.isArray(hunter.emails) ? hunter.emails : [];
  const vazs = Array.isArray(d.vazamentos_hibp) ? d.vazamentos_hibp : [];

  const dnsCards = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA'].map(tp => {
    const vals = Array.isArray(dns[tp]) ? dns[tp] : [];
    return `
      <div class="p-3 rounded-xl bg-slate-50 dark:bg-[#1A1430] border border-violet-200/70 dark:border-violet-800">
        <div class="text-[10px] font-extrabold text-indigo-600 dark:text-indigo-400 uppercase mb-1">DNS ${tp} (${vals.length})</div>
        ${vals.length ? vals.map(v => `<div class="text-[10px] font-mono text-slate-700 dark:text-violet-200 break-all">• ${escapeHtml(v)}</div>`).join('') : '<div class="text-[10px] text-slate-400">Nenhum registro</div>'}
      </div>
    `;
  }).join('');

  box.className = 'bg-white dark:bg-[#141024] p-5 rounded-2xl border border-violet-200/80 dark:border-violet-900/70 shadow-sm space-y-4 text-left';
  box.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-violet-100 dark:border-violet-900/60 pb-3">
      <div>
        <div class="text-sm font-extrabold text-slate-900 dark:text-white">🕵️ Relatório OSINT — ${escapeHtml(d.dominio)}</div>
        <div class="text-[11px] text-slate-500">Fontes: ${escapeHtml((d.fontes_utilizadas || []).join(' • '))}</div>
      </div>
      <div class="flex gap-1.5">
        <button type="button" onclick="exportarRelatorioOsint('txt')" class="px-2.5 py-1.5 rounded-lg bg-slate-100 dark:bg-[#1C1633] text-slate-700 dark:text-violet-200 text-[11px] font-bold">📄 .TXT</button>
        <button type="button" onclick="exportarRelatorioOsint('json')" class="px-2.5 py-1.5 rounded-lg bg-slate-100 dark:bg-[#1C1633] text-slate-700 dark:text-violet-200 text-[11px] font-bold">💾 .JSON</button>
      </div>
    </div>

    <div class="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
      <div class="p-3 rounded-xl bg-indigo-50/70 dark:bg-[#17142C] border border-indigo-200/70 dark:border-indigo-800">
        <div class="text-[10px] font-bold text-indigo-600 uppercase">Subdomínios (crt.sh)</div>
        <div class="text-lg font-extrabold text-slate-900 dark:text-white">${subs.length}</div>
      </div>
      <div class="p-3 rounded-xl bg-cyan-50/70 dark:bg-cyan-950/20 border border-cyan-200/70 dark:border-cyan-800">
        <div class="text-[10px] font-bold text-cyan-700 uppercase">E-mails (Hunter.io)</div>
        <div class="text-lg font-extrabold text-slate-900 dark:text-white">${hunter.ativo ? Number(hunter.total_encontrados || hEmails.length) : '-'}</div>
      </div>
      <div class="p-3 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200/70 dark:border-emerald-800">
        <div class="text-[10px] font-bold text-emerald-700 uppercase">SPF / DMARC</div>
        <div class="text-sm font-extrabold text-slate-900 dark:text-white mt-0.5">${d.spf_ativo ? '✅ SPF' : '⚠️ s/ SPF'} • ${d.dmarc_ativo ? '✅ DMARC' : '⚠️ s/ DMARC'}</div>
      </div>
      <div class="p-3 rounded-xl bg-rose-50/70 dark:bg-rose-950/20 border border-rose-200/70 dark:border-rose-800">
        <div class="text-[10px] font-bold text-rose-600 uppercase">Vazamentos HIBP</div>
        <div class="text-lg font-extrabold ${vazs.length ? 'text-rose-600' : 'text-emerald-600'}">${vazs.length}</div>
      </div>
    </div>

    <!-- Subdomínios crt.sh -->
    <div class="space-y-2">
      <div class="text-xs font-extrabold text-slate-900 dark:text-white">🌐 Subdomínios Descobertos (Certificate Transparency — crt.sh)</div>
      ${subs.length ? `
        <div class="flex flex-wrap gap-1.5 max-h-48 overflow-y-auto custom-scrollbar p-2 rounded-xl bg-slate-50 dark:bg-[#1A1430] border border-violet-200/70 dark:border-violet-800">
          ${subs.map(s => `<span class="px-2 py-0.5 rounded-lg bg-white dark:bg-[#141024] border border-indigo-200 dark:border-indigo-800 font-mono text-[10px] text-indigo-800 dark:text-indigo-200">${escapeHtml(s)}</span>`).join('')}
        </div>
      ` : `<div class="text-xs text-slate-500">Nenhum subdomínio retornado (${escapeHtml(d.crt_status || 'vazio')}).</div>`}
    </div>

    <!-- Hunter.io E-mails Corporativos -->
    <div class="space-y-2">
      <div class="text-xs font-extrabold text-slate-900 dark:text-white">
        🎯 Hunter.io — E-mails Corporativos Públicos ${hunter.padrao_email ? `<span class="font-mono text-[10px] text-indigo-600">(Padrão: ${escapeHtml(hunter.padrao_email)})</span>` : ''}
      </div>
      ${hunter.ativo ? (hEmails.length ? `
        <div class="grid sm:grid-cols-2 gap-2">
          ${hEmails.map(em => `
            <div class="p-2.5 rounded-xl bg-indigo-50/50 dark:bg-[#17142C] border border-indigo-200/70 dark:border-indigo-800 flex items-center justify-between gap-2">
              <div class="min-w-0">
                <div class="text-xs font-bold font-mono text-indigo-900 dark:text-indigo-200 truncate">${escapeHtml(em.email)}</div>
                <div class="text-[10px] text-slate-500 truncate">${escapeHtml(em.nome || 'Sem nome')} ${em.cargo ? `• ${escapeHtml(em.cargo)}` : ''} • Confiança: <b>${em.confianca}%</b></div>
              </div>
              <button type="button" onclick="document.getElementById('hibp_consulta_input').value='${escapeHtml(em.email)}'; alternarModoSearchBot('email'); executarVerificacaoEmailVazamentos(null);" class="px-2 py-1 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[10px] font-bold shrink-0">Checar Vazamento</button>
            </div>
          `).join('')}
        </div>
      ` : '<div class="text-xs text-slate-500">Nenhum e-mail público encontrado no Hunter.io para este domínio.</div>') : `
        <div class="p-3 rounded-xl bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800 text-[11px] text-amber-900 dark:text-amber-200">
          ℹ️ ${escapeHtml(hunter.erro || hunter.motivo || 'Configure sua Hunter.io API Key acima para listar e-mails corporativos públicos.')}
        </div>
      `}
    </div>

    <!-- Infraestrutura DNS -->
    <div class="space-y-2">
      <div class="text-xs font-extrabold text-slate-900 dark:text-white">📡 Infraestrutura DNS Completa</div>
      <div class="grid md:grid-cols-3 gap-2.5">${dnsCards}</div>
    </div>

    <!-- Recomendações -->
    <div class="p-3.5 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200 dark:border-violet-800 space-y-1">
      <div class="text-[11px] font-extrabold text-violet-900 dark:text-violet-200">🛡️ Recomendações de Redução de Superfície de Ataque</div>
      ${(d.recomendacoes || []).map(r => `<div class="text-[11px] text-slate-700 dark:text-violet-200">• ${escapeHtml(r)}</div>`).join('')}
    </div>
  `;
}

function exportarRelatorioOsint(formato = 'txt') {
  if (!osintHarvesterAtual) return;
  const d = osintHarvesterAtual;
  let conteudo = '';
  let mime = 'text/plain;charset=utf-8';
  let ext = 'txt';
  if (formato === 'json') {
    conteudo = JSON.stringify(d, null, 2);
    mime = 'application/json;charset=utf-8';
    ext = 'json';
  } else {
    const linhas = [
      '========================================================================',
      'SYSFIX — RELATÓRIO OSINT DE DOMÍNIO (HARVESTER PASSIVO + HUNTER.IO)',
      '========================================================================',
      `Domínio: ${d.dominio}`,
      `Data/Hora: ${d.coletado_em}`,
      `SPF: ${d.spf_ativo ? 'Ativo' : 'Ausente'} | DMARC: ${d.dmarc_ativo ? 'Ativo' : 'Ausente'}`,
      `Subdomínios (crt.sh): ${(d.subdominios || []).length}`,
      ...(d.subdominios || []).map(s => `  - ${s}`),
      '',
      '--- E-MAILS CORPORATIVOS (HUNTER.IO) ---',
      ...((d.hunter && d.hunter.emails) || []).map(e => `  - ${e.email} (${e.nome || '-'} / ${e.cargo || '-'}) [${e.confianca}%]`),
      '',
      '--- RECOMENDAÇÕES ---',
      ...(d.recomendacoes || []).map(r => `  * ${r}`),
    ];
    conteudo = linhas.join('\n');
  }
  const blob = new Blob([conteudo], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `OSINT_${(d.dominio || 'dominio').replace(/[^a-zA-Z0-9._-]/g, '_')}.${ext}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

// ==============================================================================
// WAYBACK MACHINE (WEB.ARCHIVE.ORG)
// ==============================================================================

let waybackResultadoAtual = null;

async function executarConsultaWayback(event) {
  if (event) event.preventDefault();
  const alvo = document.getElementById('wb_alvo_input')?.value?.trim() || '';
  if (!alvo) return;
  const filtro_ext = document.getElementById('wb_filtro_ext')?.value || '';
  const limite = Number.parseInt(document.getElementById('wb_limite')?.value || '80', 10) || 80;
  const apenas_200 = Boolean(document.getElementById('wb_apenas_200')?.checked);

  const btn = document.getElementById('btnExecutarWayback');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '🕰️ Buscando...';
  }
  renderizarCyberBotsDock(true);
  try {
    const res = await apiFetch('/cyber/osint/wayback', {
      method: 'POST',
      body: JSON.stringify({ alvo, filtro_ext, limite, apenas_200 }),
    });
    if (!res.ok) {
      mostrarToast(await extrairErroResposta(res, 'Erro ao consultar web.archive.org.'), 'erro');
      return;
    }
    const data = await res.json();
    waybackResultadoAtual = data;
    renderizarResultadoWayback(data);
    mostrarToast(`Wayback Machine retornou ${data.total_encontrados || 0} registro(s)!`, data.aviso ? 'erro' : 'sucesso');
  } catch (e) {
    console.error('Erro Wayback:', e);
    mostrarToast('Falha de comunicação ao consultar web.archive.org.', 'erro');
  } finally {
    renderizarCyberBotsDock(false);
    if (btn) {
      btn.disabled = false;
      btn.textContent = '🕰️ Consultar';
    }
  }
}

function renderizarResultadoWayback(d) {
  const box = document.getElementById('wb_resultado_box');
  if (!box || !d) return;
  const itens = Array.isArray(d.itens) ? d.itens : [];

  box.className = 'bg-white dark:bg-[#141024] p-5 rounded-2xl border border-violet-200/80 dark:border-violet-900/70 shadow-sm space-y-4 text-left';
  box.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-violet-100 dark:border-violet-900/60 pb-3">
      <div>
        <div class="text-sm font-extrabold text-slate-900 dark:text-white">🕰️ Histórico Wayback Machine — ${escapeHtml(d.alvo)}</div>
        <div class="text-[11px] text-slate-500">Período arquivado: <b>${escapeHtml(d.primeiro_ano)}</b> até <b>${escapeHtml(d.ultimo_ano)}</b> • Total retornado: <b>${itens.length}</b></div>
      </div>
      <div class="flex flex-wrap gap-1.5">
        <a href="${escapeHtml(d.calendario_url || 'https://web.archive.org/')}" target="_blank" rel="noopener noreferrer" class="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-[11px] font-bold">
          📅 Abrir no web.archive.org ↗
        </a>
        <button type="button" onclick="exportarRelatorioWayback('txt')" class="px-2.5 py-1.5 rounded-lg bg-slate-100 dark:bg-[#1C1633] text-slate-700 dark:text-violet-200 text-[11px] font-bold">📄 .TXT</button>
        <button type="button" onclick="exportarRelatorioWayback('json')" class="px-2.5 py-1.5 rounded-lg bg-slate-100 dark:bg-[#1C1633] text-slate-700 dark:text-violet-200 text-[11px] font-bold">💾 .JSON</button>
      </div>
    </div>

    <div class="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
      <div class="p-3 rounded-xl bg-amber-50/70 dark:bg-amber-950/20 border border-amber-200/70 dark:border-amber-900/60">
        <div class="text-[10px] font-bold text-amber-700 uppercase">URLs / Snapshots</div>
        <div class="text-lg font-extrabold text-slate-900 dark:text-white">${itens.length}</div>
      </div>
      <div class="p-3 rounded-xl bg-violet-50/70 dark:bg-[#1C1633] border border-violet-200/70 dark:border-violet-800">
        <div class="text-[10px] font-bold text-violet-600 uppercase">Primeiro Registro</div>
        <div class="text-lg font-extrabold text-slate-900 dark:text-white">${escapeHtml(d.primeiro_ano || '-')}</div>
      </div>
      <div class="p-3 rounded-xl bg-cyan-50/70 dark:bg-cyan-950/20 border border-cyan-200/70 dark:border-cyan-800">
        <div class="text-[10px] font-bold text-cyan-700 uppercase">Último Registro</div>
        <div class="text-lg font-extrabold text-slate-900 dark:text-white">${escapeHtml(d.ultimo_ano || '-')}</div>
      </div>
      <div class="p-3 rounded-xl bg-rose-50/70 dark:bg-rose-950/20 border border-rose-200/70 dark:border-rose-900/60">
        <div class="text-[10px] font-bold text-rose-600 uppercase">Alertas Exposição</div>
        <div class="text-lg font-extrabold ${d.total_alertas ? 'text-rose-600' : 'text-emerald-600'}">${Number(d.total_alertas || 0)}</div>
      </div>
    </div>

    ${d.aviso ? `<div class="p-3 rounded-xl bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800 text-xs text-amber-900 dark:text-amber-200">⚠️ ${escapeHtml(d.aviso)}</div>` : ''}

    <div class="flex items-center justify-between gap-2">
      <input type="text" id="wb_filtro_local" oninput="filtrarListaWayback()" placeholder="Filtrar URLs retornadas (ex: .pdf, admin, api, 2024)..." class="flex-1 px-3 py-1.5 rounded-xl border border-violet-200 dark:border-violet-800 bg-white dark:bg-[#1A1430] text-xs outline-none">
      <span id="wb_count_local" class="text-[11px] text-slate-500 font-semibold">${itens.length} item(ns)</span>
    </div>

    <div id="wb_lista_itens" class="space-y-2 max-h-[460px] overflow-y-auto custom-scrollbar"></div>
  `;
  filtrarListaWayback();
}

function filtrarListaWayback() {
  const listEl = document.getElementById('wb_lista_itens');
  const cntEl = document.getElementById('wb_count_local');
  if (!listEl || !waybackResultadoAtual) return;
  const termo = (document.getElementById('wb_filtro_local')?.value || '').trim().toLowerCase();
  const todos = Array.isArray(waybackResultadoAtual.itens) ? waybackResultadoAtual.itens : [];
  const filtrados = termo
    ? todos.filter(x =>
        (x.original || '').toLowerCase().includes(termo) ||
        (x.data_br || '').includes(termo) ||
        (x.categoria || '').toLowerCase().includes(termo) ||
        (x.mimetype || '').toLowerCase().includes(termo)
      )
    : todos;

  if (cntEl) cntEl.textContent = `${filtrados.length} item(ns)`;
  if (!filtrados.length) {
    listEl.innerHTML = '<div class="p-4 text-center text-slate-400 text-xs">Nenhum snapshot encontrado para esse filtro.</div>';
    return;
  }

  listEl.innerHTML = filtrados.map((x, idx) => `
    <div class="p-3 rounded-xl bg-slate-50 dark:bg-[#1A1430] border border-violet-200/70 dark:border-violet-800 flex flex-wrap items-center justify-between gap-2">
      <div class="min-w-0 flex-1">
        <div class="flex items-center gap-1.5 flex-wrap">
          <span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${_badgeSevSearchBot(x.severidade)}">${escapeHtml(x.severidade)}</span>
          <span class="text-[10px] font-bold text-amber-700 dark:text-amber-300">${escapeHtml(x.data_br)}</span>
          <span class="text-[10px] px-1.5 py-0.5 rounded bg-slate-200 dark:bg-slate-800 font-mono">HTTP ${escapeHtml(x.statuscode)}</span>
          <span class="text-[10px] text-slate-500">${escapeHtml(x.categoria)}</span>
        </div>
        <div class="text-[11px] font-mono text-violet-700 dark:text-violet-300 break-all mt-1">${escapeHtml(x.original)}</div>
      </div>
      <div class="flex items-center gap-1.5 shrink-0">
        <a href="${escapeHtml(x.wayback_url)}" target="_blank" rel="noopener noreferrer" class="px-2.5 py-1 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-[10px] font-bold">
          Ver Snapshot ↗
        </a>
        <button type="button" onclick="registrarAchadoDeWayback(${idx})" class="px-2 py-1 rounded-lg bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-800 text-[10px] font-bold">
          + Achado
        </button>
      </div>
    </div>
  `).join('');
}

async function registrarAchadoDeWayback(idx) {
  if (!waybackResultadoAtual) return;
  const termo = (document.getElementById('wb_filtro_local')?.value || '').trim().toLowerCase();
  const todos = Array.isArray(waybackResultadoAtual.itens) ? waybackResultadoAtual.itens : [];
  const filtrados = termo
    ? todos.filter(x => (x.original || '').toLowerCase().includes(termo) || (x.data_br || '').includes(termo) || (x.categoria || '').toLowerCase().includes(termo))
    : todos;
  const x = filtrados[idx];
  if (!x) return;
  const payload = {
    titulo: `[Wayback Archive] ${x.categoria}: ${x.original.slice(0, 80)}`,
    severidade: x.severidade === 'Informativa' ? 'Baixa' : (x.severidade || 'Média'),
    categoria: 'Exposição Histórica (Wayback Machine)',
    alvo: x.original,
    descricao: `URL arquivada em ${x.data_br} (HTTP ${x.statuscode}, ${x.mimetype}).\nSnapshot: ${x.wayback_url}`,
    recomendacao: 'Verifique se o recurso ainda está acessível ou contém dados sensíveis antigos; solicite remoção no Internet Archive se expuser dados confidenciais.',
  };
  const res = await apiFetch('/cyber/achados', { method: 'POST', body: JSON.stringify(payload) });
  if (!res.ok) {
    mostrarToast(await extrairErroResposta(res, 'Erro ao registrar achado.'), 'erro');
    return;
  }
  mostrarToast('Snapshot registrado em Vulnerabilidades (Patch-Bot)!', 'sucesso');
}

function exportarRelatorioWayback(formato = 'txt') {
  if (!waybackResultadoAtual) return;
  const d = waybackResultadoAtual;
  let conteudo = '';
  let mime = 'text/plain;charset=utf-8';
  let ext = 'txt';
  if (formato === 'json') {
    conteudo = JSON.stringify(d, null, 2);
    mime = 'application/json;charset=utf-8';
    ext = 'json';
  } else {
    const linhas = [
      '========================================================================',
      'SYSFIX — RELATÓRIO WAYBACK MACHINE (WEB.ARCHIVE.ORG)',
      '========================================================================',
      `Alvo: ${d.alvo}`,
      `Período: ${d.primeiro_ano} até ${d.ultimo_ano} | Total: ${d.total_encontrados}`,
      `Calendário: ${d.calendario_url}`,
      '',
      ...(d.itens || []).map(x => `[${x.data_br}] (${x.severidade} | HTTP ${x.statuscode}) ${x.original}\n  Snapshot: ${x.wayback_url}`),
    ];
    conteudo = linhas.join('\n');
  }
  const blob = new Blob([conteudo], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `Wayback_${(d.dominio || 'archive').replace(/[^a-zA-Z0-9._-]/g, '_')}.${ext}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

/**
 * @module delta-tool-gate
 * @description Deferred BM25 tool-schema budget gate and session delta-context / read-memo
 * tracker enforcing `INV-GH-04` (`createDeferredToolBridge`, Turn-0 duplicate suppression,
 * and `MEMOIZED_PRIOR_READ` caching).
 */

import { createDeferredToolBridge } from '@krusch/toolkit/harness-engineering';
import { estimateTokenCount } from '@krusch/toolkit/raw-rag';

/**
 * Computes token-level schema overhead and savings between raw and exposed tool definitions.
 *
 * @param {Array<object>} [allTools=[]] - Complete registered tool schemas.
 * @param {Array<object>} [exposedTools=[]] - Eagerly exposed tool schemas (+ meta-tools when deferred).
 * @returns {{
 *   rawToolCount: number,
 *   exposedToolCount: number,
 *   rawSchemaTokens: number,
 *   exposedSchemaTokens: number,
 *   savedSchemaTokens: number,
 *   reductionPct: number
 * }}
 */
export function measureToolSchemaSavings(allTools = [], exposedTools = []) {
  const safeAll = Array.isArray(allTools) ? allTools : [];
  const safeExposed = Array.isArray(exposedTools) ? exposedTools : [];

  const rawSchemaTokens = safeAll.length === 0 ? 0 : estimateTokenCount(JSON.stringify(safeAll));
  const exposedSchemaTokens = safeExposed.length === 0 ? 0 : estimateTokenCount(JSON.stringify(safeExposed));
  const savedSchemaTokens = Math.max(0, rawSchemaTokens - exposedSchemaTokens);
  const reductionPct = rawSchemaTokens > 0
    ? Number(((savedSchemaTokens / rawSchemaTokens) * 100).toFixed(2))
    : 0;

  return {
    rawToolCount: safeAll.length,
    exposedToolCount: safeExposed.length,
    rawSchemaTokens,
    exposedSchemaTokens,
    savedSchemaTokens,
    reductionPct
  };
}

async function dispatchWithOverride(bridge, overrideDispatcher, rawToolName, rawArgs) {
  const targetName = String(rawToolName ?? '').trim();
  const described = bridge.describe(targetName);
  if (!described.ok) {
    return {
      ok: false,
      tool: 'tool_call',
      summary: `Unknown or unexposed tool "${targetName}".`,
      data: { toolName: targetName || null, error: 'TOOL_NOT_FOUND' }
    };
  }
  if (rawArgs !== undefined && rawArgs !== null && (typeof rawArgs !== 'object' || Array.isArray(rawArgs))) {
    return {
      ok: false,
      tool: 'tool_call',
      summary: `Arguments for "${targetName}" must be a plain JSON object.`,
      data: { toolName: targetName, error: 'INVALID_ARGUMENTS' }
    };
  }
  try {
    const result = await overrideDispatcher(targetName, rawArgs || {});
    const underlyingFailed = Boolean(result && typeof result === 'object' && result.ok === false);
    return {
      ok: !underlyingFailed,
      tool: 'tool_call',
      summary: underlyingFailed
        ? `Tool "${targetName}" reported failure: ${result.summary || result.error || 'execution failed'}.`
        : `Executed "${targetName}" successfully.`,
      data: { toolName: targetName, result }
    };
  } catch (err) {
    return {
      ok: false,
      tool: 'tool_call',
      summary: `Execution of "${targetName}" threw an error: ${err.message}`,
      data: { toolName: targetName, error: err.message }
    };
  }
}

export const GEMINI_TOOL_RETRIEVAL_MODELS = Object.freeze([
  'gemini-4-hydrogen',
  'gemini-4-argon',
  'gemini-3.8-flash',
  'gemini-3.6-flash'
]);

export function isGeminiToolRetrievalSupported(modelId = '') {
  const clean = String(modelId ?? '')
    .trim()
    .toLowerCase()
    .replace(/^(?:models|google|gemini)\//, '');
  if (!clean) return false;
  return /^gemini-4(?:-|$)/.test(clean) || /^gemini-3\.(?:6|8)-flash(?:-|$)/.test(clean);
}

function escapeRegExpLiteral(value) {
  return String(value ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function extractToolIdentifier(tool) {
  const raw = tool?.name ?? tool?.function?.name ?? '';
  return typeof raw === 'string' ? raw.trim() : '';
}

function deduplicateToolsByName(tools = []) {
  if (!Array.isArray(tools) || tools.length === 0) return [];
  const seen = new Set();
  const deduped = [];
  for (const tool of tools) {
    const name = extractToolIdentifier(tool);
    if (!name || seen.has(name)) continue;
    seen.add(name);
    deduped.push(tool);
  }
  return deduped;
}

export function resolveAutoPinnedToolNames(tools = [], options = {}) {
  const safeTools = Array.isArray(tools) ? tools : [];
  const safeOpts = options && typeof options === 'object' ? options : {};
  const explicitList = Array.isArray(safeOpts.pinnedToolNames) ? safeOpts.pinnedToolNames : [];
  const referenceList = Array.isArray(safeOpts.referenceTexts) ? safeOpts.referenceTexts : [];
  const systemPrompt = typeof safeOpts.systemPrompt === 'string' ? safeOpts.systemPrompt : '';

  const pinnedSet = new Set();
  const orderedPinned = [];
  for (const item of explicitList) {
    const clean = typeof item === 'string' ? item.trim() : '';
    if (clean && !pinnedSet.has(clean)) {
      pinnedSet.add(clean);
      orderedPinned.push(clean);
    }
  }

  const corpusParts = [];
  if (systemPrompt.trim().length > 0) corpusParts.push(systemPrompt);
  for (const entry of referenceList) {
    if (typeof entry === 'string' && entry.trim().length > 0) {
      corpusParts.push(entry);
    }
  }

  const autoPinnedToolNames = [];
  if (corpusParts.length > 0 && safeTools.length > 0) {
    const combinedCorpus = corpusParts.join('\n');
    for (const tool of safeTools) {
      const name = extractToolIdentifier(tool);
      if (!name || pinnedSet.has(name)) continue;
      const boundaryRe = new RegExp(`(?<![A-Za-z0-9_:-])${escapeRegExpLiteral(name)}(?![A-Za-z0-9_:-])`);
      if (boundaryRe.test(combinedCorpus)) {
        pinnedSet.add(name);
        orderedPinned.push(name);
        autoPinnedToolNames.push(name);
      }
    }
  }

  return {
    pinnedToolNames: orderedPinned,
    autoPinnedToolNames
  };
}

export function deriveToolShortDescription(tool = {}, options = {}) {
  const safeTool = tool && typeof tool === 'object' ? tool : {};
  const safeOpts = options && typeof options === 'object' ? options : {};
  const maxChars = Number.isFinite(safeOpts.maxChars) && safeOpts.maxChars >= 24
    ? Math.floor(safeOpts.maxChars)
    : 110;
  const prefixComponent = safeOpts.prefixComponent !== false;

  const explicitShort = safeTool.short_description ?? safeTool.shortDescription;
  let baseText = typeof explicitShort === 'string' && explicitShort.trim().length > 0
    ? explicitShort.trim()
    : String(
      safeTool.description ??
      safeTool.function?.description ??
      safeTool.title ??
      safeTool.annotations?.title ??
      extractToolIdentifier(safeTool)
    ).trim();

  baseText = baseText.replace(/\s+/g, ' ');
  if (!explicitShort) {
    const sentenceMatch = baseText.match(/^(.+?[.!?])(?:\s|$)/);
    if (sentenceMatch && sentenceMatch[1].length >= 12) {
      baseText = sentenceMatch[1].trim();
    }
  }

  const componentTag = String(
    safeTool.component ?? safeTool.namespace ?? safeTool.service ?? safeTool.category ?? ''
  ).trim();
  if (
    prefixComponent &&
    componentTag.length > 0 &&
    !baseText.toLowerCase().startsWith(`[${componentTag.toLowerCase()}]`) &&
    !baseText.toLowerCase().startsWith(`${componentTag.toLowerCase()}:`)
  ) {
    baseText = `[${componentTag}] ${baseText}`;
  }

  if (baseText.length <= maxChars) return baseText;
  const budget = Math.max(16, maxChars - 3);
  const sliced = baseText.slice(0, budget);
  const lastSpace = sliced.lastIndexOf(' ');
  const cleanSlice = lastSpace >= Math.floor(budget * 0.6) ? sliced.slice(0, lastSpace) : sliced;
  return `${cleanSlice.replace(/[,:;.\s]+$/, '')}...`;
}

function toGeminiFunctionObject(tool, {
  deferLoading = false,
  includeShortDescription = false,
  maxShortDescriptionChars = 110,
  prefixComponent = true
} = {}) {
  const name = extractToolIdentifier(tool);
  const description = String(
    tool?.description ?? tool?.function?.description ?? tool?.title ?? tool?.annotations?.title ?? ''
  ).trim();
  const rawParams = tool?.parameters ?? tool?.inputSchema ?? tool?.function?.parameters;
  const parameters = rawParams && typeof rawParams === 'object' && !Array.isArray(rawParams)
    ? {
      ...rawParams,
      ...(rawParams.properties && typeof rawParams.properties === 'object' && !Array.isArray(rawParams.properties)
        ? { properties: { ...rawParams.properties } }
        : {}),
      ...(Array.isArray(rawParams.required) ? { required: [...rawParams.required] } : {})
    }
    : { type: 'object', properties: {} };

  const decl = {
    type: 'function',
    name,
    description,
    parameters
  };

  if (deferLoading === true) {
    decl.defer_loading = true;
    if (includeShortDescription !== false) {
      const shortDesc = deriveToolShortDescription(tool, {
        maxChars: maxShortDescriptionChars,
        prefixComponent
      });
      if (shortDesc && shortDesc !== description) {
        decl.short_description = shortDesc;
      }
    }
  }

  return decl;
}

export const DEFAULT_CLIENT_SEARCH_NAME = 'search_tool_registry';
const BUILTIN_CLIENT_SEARCH_NAMES = Object.freeze([
  DEFAULT_CLIENT_SEARCH_NAME,
  'tool_search',
  'search_tools',
  'resolve_client_tool_search'
]);

export function buildGeminiInteractionsTools(tools = [], options = {}) {
  const safeTools = deduplicateToolsByName(tools);
  const safeOpts = options && typeof options === 'object' ? options : {};
  const mode = safeOpts.mode === 'client' ? 'client' : 'server';
  const deferThreshold = Number.isFinite(safeOpts.deferThreshold) ? safeOpts.deferThreshold : 12;
  const searchTopK = Number.isFinite(safeOpts.searchTopK) && safeOpts.searchTopK > 0
    ? Math.floor(safeOpts.searchTopK)
    : 5;
  const maxShortDescriptionChars = Number.isFinite(safeOpts.maxShortDescriptionChars)
    ? safeOpts.maxShortDescriptionChars
    : 110;
  const prefixComponent = safeOpts.prefixComponent !== false;
  const strictModelCheck = safeOpts.strictModelCheck !== false;
  const modelSupported = safeOpts.model
    ? isGeminiToolRetrievalSupported(safeOpts.model)
    : true;

  const { pinnedToolNames: resolvedPinnedNames, autoPinnedToolNames } = resolveAutoPinnedToolNames(safeTools, {
    pinnedToolNames: safeOpts.pinnedToolNames,
    referenceTexts: safeOpts.referenceTexts,
    systemPrompt: safeOpts.systemPrompt
  });
  const pinnedSet = new Set(resolvedPinnedNames);

  const rawMcpServers = Array.isArray(safeOpts.mcpServers) ? safeOpts.mcpServers : [];
  const seenMcpNames = new Set();
  const validMcpServers = [];
  for (const srv of rawMcpServers) {
    if (!srv || typeof srv.name !== 'string' || typeof srv.url !== 'string') continue;
    const cleanName = srv.name.trim();
    const cleanUrl = srv.url.trim();
    if (!cleanName || !cleanUrl || seenMcpNames.has(cleanName)) continue;
    seenMcpNames.add(cleanName);
    validMcpServers.push(srv);
  }

  const unpinnedTools = safeTools.filter((t) => !pinnedSet.has(extractToolIdentifier(t)));
  const deferrableMcpCount = mode === 'server'
    ? validMcpServers.filter((srv) => srv.deferLoading !== false && srv.defer_loading !== false).length
    : 0;
  const totalRegistrations = safeTools.length + validMcpServers.length;
  const canUseRetrieval = !strictModelCheck || modelSupported;
  const shouldDefer = Boolean(
    canUseRetrieval &&
    (unpinnedTools.length + deferrableMcpCount) > 0 &&
    (safeOpts.forceDefer === true || totalRegistrations > deferThreshold)
  );

  const toolByName = new Map();
  const namespaces = new Set();
  for (const tool of safeTools) {
    const name = extractToolIdentifier(tool);
    toolByName.set(name, tool);
    const ns = String(tool?.component ?? tool?.namespace ?? tool?.service ?? tool?.category ?? '').trim();
    if (ns) namespaces.add(ns);
  }

  const bm25Bridge = createDeferredToolBridge(safeTools, {
    pinnedToolNames: resolvedPinnedNames,
    deferThreshold,
    forceDefer: true,
    defaultLimit: searchTopK
  });

  const clientSearchName = typeof safeOpts.clientSearchName === 'string' && safeOpts.clientSearchName.trim()
    ? safeOpts.clientSearchName.trim()
    : DEFAULT_CLIENT_SEARCH_NAME;

  function resolveClientSearchResult(callStepOrArgs = {}) {
    const isStepEnvelope = Boolean(
      callStepOrArgs &&
      typeof callStepOrArgs === 'object' &&
      ('arguments' in callStepOrArgs || 'call_id' in callStepOrArgs || callStepOrArgs.type === 'function_call')
    );
    const callId = String(callStepOrArgs?.id ?? callStepOrArgs?.call_id ?? callStepOrArgs?.callId ?? 'tsc_client_1');
    const callName = String(callStepOrArgs?.name ?? clientSearchName).trim() || clientSearchName;
    const rawArgs = isStepEnvelope
      ? (callStepOrArgs.arguments ?? callStepOrArgs.args ?? {})
      : callStepOrArgs;
    const safeArgs = rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {};

    const query = String(safeArgs.query ?? '').trim() || '*';
    const requestedNamespace = String(safeArgs.namespace ?? safeArgs.component ?? '').trim().toLowerCase();
    const limit = Number.isFinite(safeArgs.limit) && safeArgs.limit > 0
      ? Math.floor(safeArgs.limit)
      : searchTopK;

    const searchPoolLimit = (requestedNamespace || safeArgs.includePinned !== true)
      ? Math.max(limit * 4, safeTools.length)
      : limit * 2;
    const searchOut = bm25Bridge.search(query, searchPoolLimit);
    const candidates = Array.isArray(searchOut?.data?.matches) ? searchOut.data.matches : [];

    const matchedDeclarations = [];
    for (const hit of candidates) {
      if (matchedDeclarations.length >= limit) break;
      const fullTool = toolByName.get(hit.name);
      if (!fullTool) continue;
      if (pinnedSet.has(hit.name) && safeArgs.includePinned !== true) continue;
      if (requestedNamespace) {
        const toolNs = String(
          fullTool.component ?? fullTool.namespace ?? fullTool.service ?? fullTool.category ?? ''
        ).trim().toLowerCase();
        const prefixHit = hit.name.toLowerCase().startsWith(`${requestedNamespace}_`) ||
          hit.name.toLowerCase().startsWith(`${requestedNamespace}:`);
        if (toolNs !== requestedNamespace && !prefixHit) continue;
      }
      matchedDeclarations.push(toGeminiFunctionObject(fullTool, { deferLoading: false }));
    }

    if (matchedDeclarations.length === 0) {
      const nsList = namespaces.size > 0
        ? ` Available namespaces: ${Array.from(namespaces).sort().join(', ')}.`
        : '';
      return {
        type: 'function_result',
        name: callName,
        call_id: callId,
        result: [
          {
            type: 'text',
            text: `No deferred tools matched "${query}"${requestedNamespace ? ` in namespace "${requestedNamespace}"` : ''} across ${unpinnedTools.length} searchable tools.${nsList} Try broader capability keywords.`
          }
        ]
      };
    }

    return {
      type: 'function_result',
      name: callName,
      call_id: callId,
      result: matchedDeclarations
    };
  }

  if (!shouldDefer) {
    const staticTools = [
      ...safeTools.map((t) => toGeminiFunctionObject(t, { deferLoading: false })),
      ...validMcpServers.map((srv) => ({
        type: 'mcp_server',
        name: srv.name.trim(),
        url: srv.url.trim()
      }))
    ];
    return {
      mode: 'static',
      deferred: false,
      modelSupported,
      tools: staticTools,
      pinnedToolNames: resolvedPinnedNames,
      autoPinnedToolNames,
      eagerToolNames: safeTools.map((t) => extractToolIdentifier(t)),
      deferredToolNames: [],
      deferredMcpServerNames: [],
      systemInstructionHint: '',
      resolveClientSearchResult
    };
  }

  if (mode === 'client') {
    const nsSummary = namespaces.size > 0
      ? ` Available namespaces: ${Array.from(namespaces).sort().join(', ')}.`
      : '';
    const clientDescription = typeof safeOpts.clientSearchDescription === 'string' && safeOpts.clientSearchDescription.trim()
      ? safeOpts.clientSearchDescription.trim()
      : `Search ${unpinnedTools.length} specialized tools in the internal registry when loaded tools cannot complete the task.${nsSummary}`;

    const eagerTools = safeTools
      .filter((t) => pinnedSet.has(extractToolIdentifier(t)))
      .map((t) => toGeminiFunctionObject(t, { deferLoading: false }));
    const staticClientMcpEntries = validMcpServers.map((srv) => ({
      type: 'mcp_server',
      name: srv.name.trim(),
      url: srv.url.trim()
    }));

    return {
      mode: 'client',
      deferred: true,
      modelSupported,
      tools: [
        {
          type: 'tool_search',
          execution: 'client',
          name: clientSearchName,
          description: clientDescription,
          parameters: {
            type: 'object',
            properties: {
              query: { type: 'string', description: 'Tool name or capability keywords to search for.' },
              ...(namespaces.size > 0
                ? {
                  namespace: {
                    type: 'string',
                    description: `Optional service/pillar filter (${Array.from(namespaces).sort().join(', ')}).`
                  }
                }
                : {}),
              limit: { type: 'integer', description: 'Maximum number of matching tool schemas to return.' }
            },
            required: ['query']
          }
        },
        ...eagerTools,
        ...staticClientMcpEntries
      ],
      pinnedToolNames: resolvedPinnedNames,
      autoPinnedToolNames,
      eagerToolNames: eagerTools.map((t) => t.name),
      deferredToolNames: unpinnedTools.map((t) => extractToolIdentifier(t)),
      deferredMcpServerNames: [],
      systemInstructionHint: `If none of your loaded tools can complete the task, call ${clientSearchName} to discover and load matching tool schemas.`,
      resolveClientSearchResult
    };
  }

  const eagerServerTools = safeTools
    .filter((t) => pinnedSet.has(extractToolIdentifier(t)))
    .map((t) => toGeminiFunctionObject(t, { deferLoading: false }));
  const deferredServerTools = unpinnedTools.map((t) => toGeminiFunctionObject(t, {
    deferLoading: true,
    includeShortDescription: safeOpts.includeShortDescription !== false,
    maxShortDescriptionChars,
    prefixComponent
  }));
  const deferredMcpServerNames = [];
  const mcpEntries = validMcpServers.map((srv) => {
    const cleanSrvName = srv.name.trim();
    const deferSrv = srv.deferLoading !== false && srv.defer_loading !== false;
    if (deferSrv) deferredMcpServerNames.push(cleanSrvName);
    return {
      type: 'mcp_server',
      name: cleanSrvName,
      url: srv.url.trim(),
      ...(deferSrv ? { defer_loading: true } : {})
    };
  });

  return {
    mode: 'server',
    deferred: true,
    modelSupported,
    tools: [{ type: 'tool_search' }, ...eagerServerTools, ...deferredServerTools, ...mcpEntries],
    pinnedToolNames: resolvedPinnedNames,
    autoPinnedToolNames,
    eagerToolNames: eagerServerTools.map((t) => t.name),
    deferredToolNames: deferredServerTools.map((t) => t.name),
    deferredMcpServerNames,
    systemInstructionHint: 'If none of your loaded tools can complete the task, use tool search to find one.',
    resolveClientSearchResult
  };
}

export function validateGeminiStatelessToolHistory(steps = [], options = {}) {
  const safeSteps = Array.isArray(steps) ? steps : [];
  const safeOpts = options && typeof options === 'object' ? options : {};
  const deferredSet = new Set(
    (Array.isArray(safeOpts.deferredToolNames) ? safeOpts.deferredToolNames : [])
      .map((name) => String(name ?? '').trim())
      .filter(Boolean)
  );
  const deferredMcpSet = new Set(
    (Array.isArray(safeOpts.deferredMcpServerNames) ? safeOpts.deferredMcpServerNames : [])
      .map((name) => String(name ?? '').trim())
      .filter(Boolean)
  );
  const forceFnCallSignature = safeOpts.requireFunctionCallSignature === true;
  const clientSearchNames = new Set(BUILTIN_CLIENT_SEARCH_NAMES);
  if (typeof safeOpts.clientSearchName === 'string' && safeOpts.clientSearchName.trim()) {
    clientSearchNames.add(safeOpts.clientSearchName.trim());
  }
  if (Array.isArray(safeOpts.clientSearchNames)) {
    for (const rawName of safeOpts.clientSearchNames) {
      const clean = String(rawName ?? '').trim();
      if (clean) clientSearchNames.add(clean);
    }
  }

  const defects = [];
  const loadedFunctions = new Set();
  const loadedMcpTools = new Set();
  const loadedQualifiedOnlyMcpTools = new Set();
  const loadedMcpServers = new Set();
  const explicitMcpServerNames = new Set();
  const loadedToolNames = new Set();
  const seenSearchCallIds = new Set();
  const pendingSearchCalls = new Map();
  let seenThoughtInTurn = false;

  const mcpToolKey = (serverName, toolName) => JSON.stringify([serverName, toolName]);

  const resolveMcpTuple = (rawServerName, rawToolName) => {
    const server = String(rawServerName ?? '').trim();
    const tool = String(rawToolName ?? '').trim();
    if (server && tool) {
      return {
        serverName: server,
        toolName: tool,
        qualifiedName: `${server}:${tool}`,
        ambiguous: false,
        matchesDeferredServer: deferredMcpSet.has(server)
      };
    }
    if (!server && tool && tool.includes(':')) {
      const knownServers = new Set(deferredMcpSet);
      for (const loadedSrv of loadedMcpServers) knownServers.add(loadedSrv);
      for (const explicitSrv of explicitMcpServerNames) knownServers.add(explicitSrv);
      const matches = [];
      for (const candidate of knownServers) {
        const prefix = `${candidate}:`;
        if (tool.startsWith(prefix) && tool.length > prefix.length) {
          matches.push({
            serverName: candidate,
            toolName: tool.slice(prefix.length),
            qualifiedName: tool,
            matchesDeferredServer: deferredMcpSet.has(candidate)
          });
        }
      }
      if (matches.length === 1) {
        return { ...matches[0], ambiguous: false };
      }
      if (matches.length > 1) {
        return {
          serverName: '',
          toolName: '',
          qualifiedName: tool,
          ambiguous: true,
          matchesDeferredServer: matches.some((m) => m.matchesDeferredServer)
        };
      }
      const firstColon = tool.indexOf(':');
      const lastColon = tool.lastIndexOf(':');
      if (firstColon > 0 && firstColon === lastColon && firstColon < tool.length - 1) {
        const inferredServer = tool.slice(0, firstColon);
        return {
          serverName: inferredServer,
          toolName: tool.slice(firstColon + 1),
          qualifiedName: tool,
          ambiguous: false,
          matchesDeferredServer: deferredMcpSet.has(inferredServer)
        };
      }
      return {
        serverName: '',
        toolName: '',
        qualifiedName: tool,
        ambiguous: true,
        matchesDeferredServer: false
      };
    }
    return {
      serverName: server,
      toolName: tool,
      qualifiedName: server && tool ? `${server}:${tool}` : tool || server,
      ambiguous: false,
      matchesDeferredServer: Boolean(server && deferredMcpSet.has(server))
    };
  };

  const recordLoadedSchemaEntry = (entry, allowMcp = true) => {
    if (!entry || typeof entry !== 'object') return;
    const entryType = String(entry.type ?? '').trim().toLowerCase();
    const rawName = extractToolIdentifier(entry);
    const serverName = String(entry.server_name ?? entry.serverName ?? '').trim();

    if (entryType === 'mcp_server') {
      if (allowMcp && rawName) {
        loadedMcpServers.add(rawName);
        loadedToolNames.add(rawName);
      }
      return;
    }

    if (allowMcp && (entryType === 'mcp_server_tool' || entryType === 'mcp_tool' || serverName)) {
      if (serverName) {
        explicitMcpServerNames.add(serverName);
        if (rawName) {
          loadedMcpTools.add(mcpToolKey(serverName, rawName));
          loadedToolNames.add(`${serverName}:${rawName}`);
        }
      } else if (rawName && rawName.includes(':')) {
        loadedQualifiedOnlyMcpTools.add(rawName);
      }
      return;
    }

    if (entryType === 'function' || (!entryType && rawName)) {
      if (rawName) {
        loadedFunctions.add(rawName);
        loadedToolNames.add(rawName);
      }
    }
  };

  for (let idx = 0; idx < safeSteps.length; idx += 1) {
    const step = safeSteps[idx];
    if (!step || typeof step !== 'object') continue;
    const stepType = String(step.type ?? '').trim();

    if (stepType === 'user_input' || stepType === 'function_result' || stepType === 'mcp_server_tool_result') {
      seenThoughtInTurn = false;
    }
    if (stepType === 'thought') {
      seenThoughtInTurn = true;
    }

    if (
      stepType === 'tool_search_call' ||
      stepType === 'tool_search_result' ||
      stepType === 'thought' ||
      (stepType === 'function_call' && (seenThoughtInTurn || forceFnCallSignature))
    ) {
      const sig = typeof step.signature === 'string' ? step.signature.trim() : '';
      if (!sig) {
        defects.push({
          code: 'MISSING_THOUGHT_SIGNATURE',
          stepIndex: idx,
          stepType,
          toolName: stepType === 'function_call' ? (String(step.name ?? '').trim() || null) : null,
          detail: `Step "${stepType}" at index ${idx} is missing its opaque "signature" field required for stateless replay.`
        });
      }
    }

    if (stepType === 'tool_search_call') {
      const callId = String(step.id ?? '').trim();
      if (callId) {
        seenSearchCallIds.add(callId);
        pendingSearchCalls.set(callId, idx);
      }
    } else if (stepType === 'tool_search_result') {
      const callId = String(step.call_id ?? '').trim();
      if (!callId || !seenSearchCallIds.has(callId)) {
        defects.push({
          code: 'ORPHANED_TOOL_SEARCH_RESULT',
          stepIndex: idx,
          stepType,
          toolName: null,
          detail: `tool_search_result "${callId || '<missing>'}" at index ${idx} has no preceding matching tool_search_call step.`
        });
      } else {
        pendingSearchCalls.delete(callId);
      }
      const loadedEntries = Array.isArray(step.result) ? step.result : [];
      for (const entry of loadedEntries) {
        if (!entry || typeof entry !== 'object') continue;
        const entryType = String(entry.type ?? '').trim().toLowerCase();
        if (entryType === 'mcp_server') {
          recordLoadedSchemaEntry(entry, true);
        } else {
          const serverName = String(entry.server_name ?? entry.serverName ?? '').trim();
          if (serverName) explicitMcpServerNames.add(serverName);
        }
      }
      for (const entry of loadedEntries) {
        if (!entry || typeof entry !== 'object' || String(entry.type ?? '').trim().toLowerCase() !== 'mcp_server') {
          recordLoadedSchemaEntry(entry, true);
        }
      }
    } else if (stepType === 'function_call' || stepType === 'function_result') {
      const fnName = String(step.name ?? '').trim();
      if (stepType === 'function_result' && clientSearchNames.has(fnName)) {
        const loadedEntries = Array.isArray(step.result) ? step.result : [];
        for (const entry of loadedEntries) {
          if (entry && typeof entry === 'object' && entry.type === 'function') {
            recordLoadedSchemaEntry(entry, false);
          }
        }
      } else if (fnName && deferredSet.has(fnName) && !loadedFunctions.has(fnName)) {
        defects.push({
          code: 'MISSING_CIRCULATED_TOOL_CONTEXT',
          stepIndex: idx,
          stepType,
          toolName: fnName,
          detail: `Deferred function "${fnName}" at step ${idx} (${stepType}) has no preceding tool_search_result loading its schema.`
        });
      }
    } else if (stepType === 'mcp_server_tool_call' || stepType === 'mcp_server_tool_result') {
      const resolved = resolveMcpTuple(step.server_name, step.name);
      const toolKey = !resolved.ambiguous && resolved.serverName && resolved.toolName
        ? mcpToolKey(resolved.serverName, resolved.toolName)
        : '';
      const requiresSearch = Boolean(
        resolved.matchesDeferredServer ||
        (resolved.qualifiedName && deferredSet.has(resolved.qualifiedName))
      );
      const isLoadedMcpTool = (key) => {
        if (!key) return false;
        if (loadedMcpTools.has(key)) return true;
        for (const qualifiedName of loadedQualifiedOnlyMcpTools) {
          const candidate = resolveMcpTuple('', qualifiedName);
          if (
            !candidate.ambiguous &&
            candidate.serverName &&
            candidate.toolName &&
            mcpToolKey(candidate.serverName, candidate.toolName) === key
          ) {
            return true;
          }
        }
        return false;
      };
      if (requiresSearch && !isLoadedMcpTool(toolKey)) {
        defects.push({
          code: 'MISSING_CIRCULATED_TOOL_CONTEXT',
          stepIndex: idx,
          stepType,
          toolName: resolved.qualifiedName || null,
          detail: resolved.ambiguous
            ? `Deferred MCP tool "${resolved.qualifiedName}" at step ${idx} (${stepType}) has an ambiguous server/tool split and cannot match a loaded schema.`
            : `Deferred MCP tool "${resolved.qualifiedName}" at step ${idx} (${stepType}) has no preceding tool_search_result loading its schema.`
        });
      }
    }
  }

  for (const [callId, callIdx] of pendingSearchCalls.entries()) {
    defects.push({
      code: 'MISSING_TOOL_SEARCH_RESULT',
      stepIndex: callIdx,
      stepType: 'tool_search_call',
      toolName: null,
      detail: `tool_search_call "${callId}" at index ${callIdx} has no matching tool_search_result step; loaded schemas would be lost on replay.`
    });
  }

  for (const qualifiedName of loadedQualifiedOnlyMcpTools) {
    const resolved = resolveMcpTuple('', qualifiedName);
    if (!resolved.ambiguous && resolved.serverName && resolved.toolName) {
      loadedToolNames.add(resolved.qualifiedName);
    }
  }

  return {
    valid: defects.length === 0,
    loadedToolNames: Array.from(loadedToolNames),
    defects
  };
}

/**
 * Wraps `createDeferredToolBridge` (`@krusch/toolkit/harness-engineering`) with token-level
 * schema savings accounting, prompt-reference auto-pinning, Gemini `v1beta/interactions`
 * Tool Retrieval compilation, and meta-tool dispatch (`tool_search`, `tool_describe`, `tool_call`).
 */
export function createToolBudgetGate({
  tools = [],
  pinnedToolNames = [],
  referenceTexts = [],
  systemPrompt = '',
  deferThreshold = 12,
  forceDefer = false,
  searchTopK = 5,
  dispatcher
} = {}) {
  const safeTools = deduplicateToolsByName(tools);
  const {
    pinnedToolNames: resolvedPinnedToolNames,
    autoPinnedToolNames
  } = resolveAutoPinnedToolNames(safeTools, {
    pinnedToolNames,
    referenceTexts,
    systemPrompt
  });

  const bridge = createDeferredToolBridge(safeTools, {
    pinnedToolNames: resolvedPinnedToolNames,
    deferThreshold,
    forceDefer,
    defaultLimit: searchTopK,
    dispatcher
  });

  const exposedTools = bridge.getExposedTools();
  const savings = measureToolSchemaSavings(safeTools, exposedTools);

  async function invokeMetaTool(name, args = {}, overrideDispatcher = dispatcher) {
    const safeArgs = args && typeof args === 'object' && !Array.isArray(args) ? args : {};

    if (name === 'tool_search') {
      return bridge.search(safeArgs.query ?? '', safeArgs.limit ?? searchTopK);
    }

    if (name === 'tool_describe') {
      return bridge.describe(safeArgs.toolName ?? safeArgs.name ?? '');
    }

    if (name === 'tool_call') {
      const targetToolName = safeArgs.toolName ?? safeArgs.name ?? '';
      const innerArgs = safeArgs.args !== undefined ? safeArgs.args : {};
      if (typeof overrideDispatcher === 'function' && overrideDispatcher !== dispatcher) {
        return dispatchWithOverride(bridge, overrideDispatcher, targetToolName, innerArgs);
      }
      return bridge.call(targetToolName, innerArgs);
    }

    if (typeof overrideDispatcher === 'function' && overrideDispatcher !== dispatcher) {
      return dispatchWithOverride(bridge, overrideDispatcher, name, safeArgs);
    }
    return bridge.call(name, safeArgs);
  }

  function toGeminiInteractionsTools(geminiOptions = {}) {
    const safeGeminiOpts = geminiOptions && typeof geminiOptions === 'object' ? geminiOptions : {};
    return buildGeminiInteractionsTools(safeTools, {
      pinnedToolNames: resolvedPinnedToolNames,
      deferThreshold,
      forceDefer,
      searchTopK,
      ...safeGeminiOpts
    });
  }

  return {
    deferred: bridge.shouldDefer,
    exposedTools,
    pinnedToolNames: resolvedPinnedToolNames,
    autoPinnedToolNames,
    savings,
    bridge,
    invokeMetaTool,
    toGeminiInteractionsTools
  };
}

/**
 * Tracks Turn-0 seeded chunk IDs, workspace file SHA-256 digests, and memoized read calls
 * so mid-session retrieval and repeated reads never re-inject duplicate tokens (`INV-GH-04`).
 *
 * @param {object} [options={}]
 * @param {string[]} [options.initialChunkIds=[]]
 * @param {Record<string, string>} [options.initialFileDigests={}]
 */
export function createDeltaContextTracker({ initialChunkIds = [], initialFileDigests = {} } = {}) {
  const normalizedInitialIds = Array.isArray(initialChunkIds)
    ? initialChunkIds.map((id) => String(id ?? '')).filter(Boolean)
    : [];
  const seenChunkIds = new Set(normalizedInitialIds);
  const turn0SeededIds = new Set(normalizedInitialIds);
  let turn0SeededCount = turn0SeededIds.size;

  const fileDigests = new Map();
  if (initialFileDigests && typeof initialFileDigests === 'object') {
    for (const [relPath, digest] of Object.entries(initialFileDigests)) {
      if (relPath && digest !== undefined && digest !== null) {
        fileDigests.set(String(relPath), String(digest));
      }
    }
  }

  const readMemo = new Map();
  let turn0DuplicatesSuppressed = 0;
  let memoizedReads = 0;

  function seedTurnZero({ chunkIds = [], fileDigests: nextDigests = {} } = {}) {
    if (Array.isArray(chunkIds)) {
      for (const rawId of chunkIds) {
        const id = String(rawId ?? '');
        if (id) {
          seenChunkIds.add(id);
          turn0SeededIds.add(id);
        }
      }
      turn0SeededCount = turn0SeededIds.size;
    }

    if (nextDigests && typeof nextDigests === 'object') {
      for (const [relPath, digest] of Object.entries(nextDigests)) {
        if (!relPath) continue;
        if (digest === null) {
          fileDigests.delete(String(relPath));
        } else if (digest !== undefined) {
          fileDigests.set(String(relPath), String(digest));
        }
      }
    }

    return {
      turn0SeededChunks: turn0SeededCount,
      totalSeenChunks: seenChunkIds.size,
      trackedFileDigests: fileDigests.size
    };
  }

  function filterDeltaChunks(chunks = []) {
    const safeChunks = Array.isArray(chunks) ? chunks : [];
    const novelChunks = [];
    let suppressedCount = 0;

    for (const chunk of safeChunks) {
      let id = '';
      if (typeof chunk === 'string') {
        id = chunk;
      } else if (chunk && typeof chunk === 'object') {
        for (const cand of [chunk.chunkId, chunk.chunk_id, chunk.windowId, chunk.entryId, chunk.id, chunk.contentHash]) {
          if (cand !== undefined && cand !== null && String(cand) !== '') {
            id = String(cand);
            break;
          }
        }
      }

      if (id && seenChunkIds.has(id)) {
        suppressedCount += 1;
        turn0DuplicatesSuppressed += 1;
        continue;
      }

      if (id) {
        seenChunkIds.add(id);
      }
      novelChunks.push(chunk);
    }

    return {
      novelChunks,
      suppressedCount,
      totalSeenChunks: seenChunkIds.size
    };
  }

  function hasSeenFileDigest(relPath, digest) {
    return Boolean(relPath && digest && fileDigests.get(String(relPath)) === String(digest));
  }

  function recordFileDigest(relPath, digest) {
    if (!relPath) return;
    if (digest === null) {
      fileDigests.delete(String(relPath));
    } else if (digest !== undefined) {
      fileDigests.set(String(relPath), String(digest));
    }
  }

  function checkReadMemo(callSignature) {
    if (readMemo.has(callSignature)) {
      memoizedReads += 1;
      return {
        hit: true,
        entry: readMemo.get(callSignature)
      };
    }
    return {
      hit: false,
      entry: null
    };
  }

  function recordReadMemo(callSignature, entry = {}) {
    const safeEntry = entry && typeof entry === 'object' ? entry : {};
    const stored = {
      preview: String(safeEntry.preview ?? ''),
      step: Number(safeEntry.step ?? 0),
      recordedAtMs: Date.now()
    };
    readMemo.set(callSignature, stored);
    return stored;
  }

  function clearReadMemo() {
    const cleared = readMemo.size;
    readMemo.clear();
    return cleared;
  }

  function getMetrics() {
    return {
      turn0SeededChunks: turn0SeededCount,
      totalSeenChunks: seenChunkIds.size,
      trackedFileDigests: fileDigests.size,
      turn0DuplicatesSuppressed,
      memoizedReads,
      cachedReadSignatures: readMemo.size
    };
  }

  return {
    seedTurnZero,
    filterDeltaChunks,
    hasSeenFileDigest,
    recordFileDigest,
    checkReadMemo,
    recordReadMemo,
    clearReadMemo,
    getMetrics
  };
}

import { FormEvent, useCallback, useEffect, useState } from "react";
import type { AuthSession } from "./authTypes";

interface RagCitation {
  document_id: string;
  source_type: string;
  source_id: string | null;
  title: string;
  snippet: string;
  score: number;
}

interface AgentOutputSummary {
  agent_name: string;
  status: string;
  summary: string;
  findings: string[];
  recommendations: string[];
  risk_score: number;
  tool_calls_used: string[];
  total_tokens: number;
}

interface OrchestratorResult {
  execution_id: string;
  status: string;
  answer: string;
  summary: string;
  selected_agents: string[];
  agent_outputs: AgentOutputSummary[];
  rag_citations: RagCitation[];
  recommended_actions: string[];
  confidence: number;
  risk_score: number;
  provider: string;
  model_name: string;
  total_tokens: number;
  execution_time_ms: number;
  retries_used: number;
}

interface IncidentOption {
  id: string;
  incident_number: string;
  title: string;
  severity: string;
  status: string;
}

interface ExecutionRecord {
  id: string;
  agent_name: string;
  model_name: string;
  status: string;
  total_tokens: number;
  execution_time_ms: number;
  input_summary: string | null;
  started_at: string;
  token_budget?: number;
  retries_used?: number;
  within_budget?: boolean;
}

interface ReliabilityMetrics {
  total_executions: number;
  completed_count: number;
  failed_count: number;
  timed_out_count: number;
  blocked_count: number;
  success_rate: number;
  total_retries: number;
  timeout_count: number;
  total_tokens: number;
  avg_tokens_per_run: number;
  avg_execution_time_ms: number;
  default_token_budget: number;
  budget_compliance_rate: number;
}

interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  result?: OrchestratorResult;
}

const QUICK_PROMPTS = [
  "Summarize this security incident",
  "Investigate suspicious login activity",
  "What are our top remediation priorities?",
  "Generate an investigation report and compliance check",
];

export function AssistantPage({ session }: { session: AuthSession | null }) {
  const [question, setQuestion] = useState("");
  const [incidents, setIncidents] = useState<IncidentOption[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [executions, setExecutions] = useState<ExecutionRecord[]>([]);
  const [reliability, setReliability] = useState<ReliabilityMetrics | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const loadContextData = useCallback(async () => {
    if (!session) return;
    try {
      const [incRes, execRes, relRes] = await Promise.all([
        fetch("/api/v1/incidents?limit=25", {
          headers: { Authorization: `Bearer ${session.accessToken}` },
        }),
        fetch("/api/v1/ai/executions?limit=10", {
          headers: { Authorization: `Bearer ${session.accessToken}` },
        }),
        fetch("/api/v1/ai/reliability", {
          headers: { Authorization: `Bearer ${session.accessToken}` },
        }),
      ]);
      if (incRes.ok) {
        const incData = (await incRes.json()) as IncidentOption[];
        setIncidents(incData);
      }
      if (execRes.ok) {
        const execData = (await execRes.json()) as ExecutionRecord[];
        setExecutions(execData);
      }
      if (relRes.ok) {
        const relData = (await relRes.json()) as Partial<ReliabilityMetrics>;
        if (typeof relData?.success_rate === "number") {
          setReliability(relData as ReliabilityMetrics);
        }
      }
    } catch {
      // Ignore transient load failures
    }
  }, [session]);

  useEffect(() => {
    if (!session) return;
    let active = true;
    async function fetchInitialData(authSession: AuthSession) {
      try {
        const [incRes, execRes, relRes] = await Promise.all([
          fetch("/api/v1/incidents?limit=25", {
            headers: { Authorization: `Bearer ${authSession.accessToken}` },
          }),
          fetch("/api/v1/ai/executions?limit=10", {
            headers: { Authorization: `Bearer ${authSession.accessToken}` },
          }),
          fetch("/api/v1/ai/reliability", {
            headers: { Authorization: `Bearer ${authSession.accessToken}` },
          }),
        ]);
        if (!active) return;
        if (incRes.ok) {
          setIncidents((await incRes.json()) as IncidentOption[]);
        }
        if (execRes.ok) {
          setExecutions((await execRes.json()) as ExecutionRecord[]);
        }
        if (relRes.ok) {
          const relData = (await relRes.json()) as Partial<ReliabilityMetrics>;
          if (typeof relData?.success_rate === "number") {
            setReliability(relData as ReliabilityMetrics);
          }
        }
      } catch {
        // Ignore transient load failures
      }
    }
    void fetchInitialData(session);
    return () => {
      active = false;
    };
  }, [session]);

  const submitQuery = async (promptText: string, mode: "query" | "investigate" = "query") => {
    if (!session) return;
    const trimmed = promptText.trim();
    if (!trimmed) return;

    setErrorMessage(null);
    setLoading(true);
    const userMsg: ChatMessage = {
      id: `user-${Date.now()}`,
      role: "user",
      content: trimmed,
    };
    setMessages((prev) => [...prev, userMsg]);

    try {
      const endpoint =
        mode === "investigate" && selectedIncidentId
          ? "/api/v1/ai/investigate-incident"
          : "/api/v1/ai/assistant/query";

      const payload =
        mode === "investigate" && selectedIncidentId
          ? { incident_id: selectedIncidentId, question: trimmed }
          : {
              question: trimmed,
              incident_id: selectedIncidentId || null,
              conversation_history: messages.slice(-6).map((m) => ({
                role: m.role,
                content: m.content.slice(0, 500),
              })),
            };

      const res = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.accessToken}`,
        },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const errBody = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(errBody.detail || `Assistant request failed (${res.status})`);
      }

      const data = (await res.json()) as OrchestratorResult;
      const assistantMsg: ChatMessage = {
        id: `assistant-${data.execution_id}`,
        role: "assistant",
        content: data.answer,
        result: data,
      };
      setMessages((prev) => [...prev, assistantMsg]);
      setQuestion("");
      void loadContextData();
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to reach AI Assistant");
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    void submitQuery(question, "query");
  };

  return (
    <section data-testid="sentinelx-assistant-page" className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white">AI Security Assistant</h2>
          <p className="text-sm text-slate-400">
            RAG-grounded SOC assistant coordinated by the multi-agent Security Orchestrator.
          </p>
        </div>
        {session && (
          <div className="flex flex-wrap items-center gap-2">
            <select
              data-testid="assistant-incident-select"
              value={selectedIncidentId}
              onChange={(e) => setSelectedIncidentId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-200"
            >
              <option value="">All tenant context (no incident pinned)</option>
              {incidents.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.incident_number}: {inc.title} ({inc.severity})
                </option>
              ))}
            </select>
            <button
              type="button"
              data-testid="assistant-investigate-button"
              disabled={!selectedIncidentId || loading}
              onClick={() =>
                void submitQuery(
                  question.trim() || "Summarize this security incident and recommend containment steps.",
                  "investigate",
                )
              }
              className="rounded-lg bg-indigo-600 px-3 py-1.5 text-sm font-medium text-white transition hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              Investigate Incident
            </button>
          </div>
        )}
      </div>

      {!session && (
        <div
          data-testid="assistant-auth-required"
          className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200"
        >
          Sign in to ask questions, run RAG investigations, and inspect AI agent execution logs.
        </div>
      )}

      {errorMessage && (
        <div
          data-testid="assistant-error-message"
          className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-200"
        >
          {errorMessage}
        </div>
      )}

      {session && (
        <>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
            <div className="flex flex-wrap gap-2">
              {QUICK_PROMPTS.map((prompt) => (
                <button
                  key={prompt}
                  type="button"
                  disabled={loading}
                  onClick={() => void submitQuery(prompt, selectedIncidentId ? "investigate" : "query")}
                  className="rounded-full border border-slate-700 bg-slate-800/80 px-3 py-1 text-xs text-slate-300 transition hover:border-cyan-500/50 hover:text-cyan-300"
                >
                  {prompt}
                </button>
              ))}
            </div>

            <div
              data-testid="assistant-messages"
              className="max-h-96 space-y-3 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/60 p-4"
            >
              {messages.length === 0 ? (
                <p className="text-sm text-slate-500">
                  Ask a natural-language question about incidents, suspicious logins, vulnerabilities, or
                  security policies.
                </p>
              ) : (
                messages.map((msg) => (
                  <div
                    key={msg.id}
                    data-testid={msg.role === "assistant" ? "assistant-reply" : "assistant-user-msg"}
                    className={`rounded-lg p-3 text-sm ${
                      msg.role === "user"
                        ? "ml-8 border border-cyan-500/30 bg-cyan-500/10 text-cyan-100"
                        : "mr-8 border border-slate-700 bg-slate-900 text-slate-200"
                    }`}
                  >
                    <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-400">
                      {msg.role === "user" ? "SOC Analyst" : "Security Orchestrator"}
                    </div>
                    <p className="whitespace-pre-wrap">{msg.content}</p>
                    {msg.result && (
                      <div className="mt-3 space-y-2 border-t border-slate-800 pt-2 text-xs text-slate-400">
                        <div className="flex flex-wrap gap-3">
                          <span>Agents: {msg.result.selected_agents.join(", ")}</span>
                          <span>Risk: {msg.result.risk_score}/100</span>
                          <span>Tokens: {msg.result.total_tokens}</span>
                          <span>Latency: {msg.result.execution_time_ms}ms</span>
                        </div>
                        {msg.result.rag_citations.length > 0 && (
                          <div data-testid="assistant-citations">
                            <span className="font-medium text-slate-300">RAG Sources: </span>
                            {msg.result.rag_citations.map((c) => `${c.title} (${c.source_type})`).join(" | ")}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>

            <form onSubmit={handleSubmit} className="flex gap-2">
              <input
                type="text"
                data-testid="assistant-query-input"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Ask about incident summaries, suspicious logins, remediation priorities..."
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="submit"
                data-testid="assistant-send-button"
                disabled={loading || !question.trim()}
                className="rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {loading ? "Analyzing..." : "Ask Assistant"}
              </button>
            </form>
          </div>

          {reliability && (
            <div
              data-testid="assistant-reliability-panel"
              className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 sm:grid-cols-2 lg:grid-cols-4"
            >
              <div>
                <p className="text-xs text-slate-400">Agent Success Rate</p>
                <p className="mt-1 text-sm font-semibold text-emerald-300">
                  {reliability.success_rate}% ({reliability.completed_count}/{reliability.total_executions})
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">Retries &amp; Timeouts</p>
                <p className="mt-1 text-sm font-semibold text-white">
                  {reliability.total_retries} retries / {reliability.timeout_count} timeouts
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">Avg Tokens / Latency</p>
                <p className="mt-1 text-sm font-semibold text-white">
                  {reliability.avg_tokens_per_run} tok / {reliability.avg_execution_time_ms}ms
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">
                  Budget Compliance ({reliability.default_token_budget} tok)
                </p>
                <p className="mt-1 text-sm font-semibold text-cyan-300">
                  {reliability.budget_compliance_rate}%
                </p>
              </div>
            </div>
          )}

          <div
            data-testid="assistant-executions-panel"
            className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3"
          >
            <h3 className="text-sm font-semibold text-white">Recent AI Agent Executions</h3>
            {executions.length === 0 ? (
              <p className="text-xs text-slate-500">No agent executions recorded yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs text-slate-300">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3">Agent</th>
                      <th className="py-2 pr-3">Model</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3">Tokens</th>
                      <th className="py-2 pr-3">Latency</th>
                      <th className="py-2">Input Summary</th>
                    </tr>
                  </thead>
                  <tbody>
                    {executions.map((ex) => (
                      <tr key={ex.id} className="border-b border-slate-800/60">
                        <td className="py-2 pr-3 font-medium text-cyan-300">{ex.agent_name}</td>
                        <td className="py-2 pr-3">{ex.model_name}</td>
                        <td className="py-2 pr-3">{ex.status}</td>
                        <td className="py-2 pr-3">{ex.total_tokens}</td>
                        <td className="py-2 pr-3">{ex.execution_time_ms}ms</td>
                        <td className="py-2 truncate max-w-xs">{ex.input_summary || "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}

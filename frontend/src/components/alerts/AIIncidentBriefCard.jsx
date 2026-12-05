import React from 'react';
import {
  Sparkles,
  RefreshCw,
  ShieldAlert,
  CheckSquare,
  ListChecks,
  BookOpen,
  Info,
  AlertTriangle,
} from 'lucide-react';
import { Card, CardHeader, CardBody } from '../ui/Card';
import { Button } from '../ui/Button';
import { Badge } from '../ui/Badge';

const SOURCE_BADGE = {
  gemini: { label: 'Live Gemini AI', variant: 'teal' },
  cached: { label: 'Cached AI Brief', variant: 'info' },
  fallback: { label: 'Local Fallback Engine', variant: 'warning' },
};

const CONFIDENCE_BADGE = {
  high: 'critical',
  medium: 'medium',
  low: 'low',
};

export function AIIncidentBriefCard({
  brief,
  source = 'fallback',
  onGenerate,
  onRegenerate,
  generating = false,
  canGenerate = true,
  error = null,
}) {
  const sourceConfig = SOURCE_BADGE[source] || SOURCE_BADGE.fallback;

  if (!brief && !generating) {
    return (
      <Card>
        <CardHeader
          title="AI Threat Reasoning & Incident Brief"
          subtitle="Generate a structured analyst brief synthesized from observed telemetry deviations"
          icon={Sparkles}
        />
        <CardBody>
          {error && (
            <div className="mb-4 flex items-start gap-2.5 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--status-critical)]">
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex flex-col items-center justify-center rounded-[var(--radius-md)] border border-dashed border-border-subtle bg-surface-secondary/50 px-6 py-8 text-center">
            <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-[var(--accent-border)] bg-[var(--accent-tint)] text-accent">
              <Sparkles className="h-5 w-5" />
            </div>
            <h4 className="text-sm font-semibold text-fg-primary">
              No Incident Brief Generated Yet
            </h4>
            <p className="mt-1 max-w-md text-xs text-fg-secondary">
              Run AI threat synthesis to explain behavioral feature spikes, craft a chronological activity narrative, and outline next SOC verification steps.
            </p>
            {canGenerate && onGenerate && (
              <Button
                variant="primary"
                size="sm"
                icon={Sparkles}
                onClick={onGenerate}
                className="mt-4"
              >
                Generate AI Incident Brief
              </Button>
            )}
          </div>
        </CardBody>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader
        title="AI Threat Reasoning & Incident Brief"
        subtitle="Structured behavioral interpretation and SOC triage guidance"
        icon={Sparkles}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={sourceConfig.variant} size="sm" dot>
              {sourceConfig.label}
            </Badge>
            {brief?.confidence && (
              <Badge
                variant={CONFIDENCE_BADGE[brief.confidence.toLowerCase()] || 'neutral'}
                size="sm"
              >
                Confidence: {brief.confidence}
              </Badge>
            )}
            {canGenerate && (onRegenerate || onGenerate) && (
              <Button
                variant="secondary"
                size="xs"
                icon={RefreshCw}
                loading={generating}
                onClick={onRegenerate || onGenerate}
              >
                {generating ? 'Synthesizing...' : 'Regenerate Brief'}
              </Button>
            )}
          </div>
        }
      />

      <CardBody className="space-y-5">
        {error && (
          <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-[var(--status-critical-border)] bg-[var(--status-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--status-critical)]">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {generating && !brief ? (
          <div className="space-y-3 py-4">
            <div className="h-4 w-3/4 animate-pulse rounded bg-surface-secondary" />
            <div className="h-4 w-full animate-pulse rounded bg-surface-secondary" />
            <div className="h-4 w-5/6 animate-pulse rounded bg-surface-secondary" />
          </div>
        ) : (
          brief && (
            <>
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <section className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
                  <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-fg-muted mb-2">
                    <Info className="h-3.5 w-3.5 text-accent" />
                    Executive Incident Summary
                  </div>
                  <p className="text-sm leading-relaxed text-fg-primary">
                    {brief.incident_summary}
                  </p>
                </section>

                <section className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
                  <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-fg-muted mb-2">
                    <ShieldAlert className="h-3.5 w-3.5 text-[var(--status-high)]" />
                    Technical Risk Explanation
                  </div>
                  <p className="text-sm leading-relaxed text-fg-secondary">
                    {brief.risk_explanation}
                  </p>
                </section>
              </div>

              {brief.behavioral_story && (
                <section className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
                  <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-fg-muted mb-2">
                    <BookOpen className="h-3.5 w-3.5 text-accent" />
                    Behavioral Narrative
                  </div>
                  <p className="text-sm leading-relaxed text-fg-secondary">
                    {brief.behavioral_story}
                  </p>
                </section>
              )}

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {Array.isArray(brief.key_indicators) && brief.key_indicators.length > 0 && (
                  <section className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
                    <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-fg-muted mb-3">
                      <ListChecks className="h-3.5 w-3.5 text-accent" />
                      Key Behavioral Indicators
                    </div>
                    <ul className="space-y-2">
                      {brief.key_indicators.map((indicator, idx) => (
                        <li key={idx} className="flex items-start gap-2.5 text-xs leading-relaxed text-fg-secondary">
                          <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-accent" />
                          <span>{indicator}</span>
                        </li>
                      ))}
                    </ul>
                  </section>
                )}

                {Array.isArray(brief.recommended_investigation_steps) &&
                  brief.recommended_investigation_steps.length > 0 && (
                    <section className="rounded-[var(--radius-md)] border border-border-subtle bg-surface-secondary p-4">
                      <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-fg-muted mb-3">
                        <CheckSquare className="h-3.5 w-3.5 text-[var(--status-low)]" />
                        Recommended Investigation Steps
                      </div>
                      <ol className="space-y-2">
                        {brief.recommended_investigation_steps.map((step, idx) => (
                          <li key={idx} className="flex items-start gap-2.5 text-xs leading-relaxed text-fg-secondary">
                            <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border border-border-strong bg-surface text-[10px] font-mono font-semibold text-fg-primary">
                              {idx + 1}
                            </span>
                            <span>{step}</span>
                          </li>
                        ))}
                      </ol>
                    </section>
                  )}
              </div>

              {Array.isArray(brief.possible_risk_categories) &&
                brief.possible_risk_categories.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <span className="text-xs font-medium text-fg-muted mr-1">
                      Risk Categories:
                    </span>
                    {brief.possible_risk_categories.map((cat, idx) => (
                      <Badge key={idx} variant="neutral" size="sm">
                        {cat}
                      </Badge>
                    ))}
                  </div>
                )}

              {brief.disclaimer && (
                <div className="flex items-start gap-2 rounded-[var(--radius-md)] border border-border-subtle bg-app px-3.5 py-2.5 text-[11px] text-fg-muted">
                  <Info className="h-3.5 w-3.5 shrink-0 mt-0.5 text-fg-muted" />
                  <span>{brief.disclaimer}</span>
                </div>
              )}
            </>
          )
        )}
      </CardBody>
    </Card>
  );
}

export default AIIncidentBriefCard;

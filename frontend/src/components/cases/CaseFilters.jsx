import React from 'react';
import { Search, RotateCcw, Filter } from 'lucide-react';
import { Card, CardHeader, CardBody } from '../ui/Card';
import { Button } from '../ui/Button';
import { Input, Select } from '../ui/Input';

export default function CaseFilters({
  search,
  setSearch,
  status,
  setStatus,
  severity,
  setSeverity,
  priority,
  setPriority,
  source,
  setSource,
  onReset,
  onSearchSubmit,
}) {
  return (
    <Card>
      <CardHeader
        title="Case Triage & Filters"
        icon={Filter}
        actions={
          <Button
            type="button"
            variant="ghost"
            size="xs"
            icon={RotateCcw}
            onClick={onReset}
          >
            Reset Filters
          </Button>
        }
      />
      <CardBody>
        <form
          onSubmit={onSearchSubmit}
          className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3"
        >
          <Input
            icon={Search}
            mono
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search Case ID or Title..."
            aria-label="Search cases"
          />

          <Select
            aria-label="Filter by status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            <option value="">Status: All</option>
            <option value="OPEN">Status: OPEN</option>
            <option value="INVESTIGATING">Status: INVESTIGATING</option>
            <option value="RESOLVED">Status: RESOLVED</option>
            <option value="CLOSED">Status: CLOSED</option>
          </Select>

          <Select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
          >
            <option value="">Severity: All</option>
            <option value="CRITICAL">Severity: CRITICAL</option>
            <option value="HIGH">Severity: HIGH</option>
            <option value="MEDIUM">Severity: MEDIUM</option>
            <option value="LOW">Severity: LOW</option>
          </Select>

          <Select
            aria-label="Filter by priority"
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
          >
            <option value="">Priority: All</option>
            <option value="CRITICAL">Priority: CRITICAL</option>
            <option value="HIGH">Priority: HIGH</option>
            <option value="MEDIUM">Priority: MEDIUM</option>
            <option value="LOW">Priority: LOW</option>
          </Select>

          <Select
            aria-label="Filter by telemetry source"
            value={source}
            onChange={(e) => setSource(e.target.value)}
          >
            <option value="">Source: All</option>
            <option value="CERT">Source: REAL CERT DATA</option>
            <option value="MANUAL">Source: MANUAL / UNVERIFIED</option>
            <option value="SIMULATOR">Source: SIMULATED</option>
            <option value="MIXED">Source: MIXED</option>
          </Select>
        </form>
      </CardBody>
    </Card>
  );
}

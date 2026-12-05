import React, { useState, useEffect } from 'react';
import { RefreshCw } from 'lucide-react';
import { getAlertStats } from '../services/api';
import AlertTrendChart from '../components/dashboard/AlertTrendChart';
import SeverityDonutChart from '../components/dashboard/SeverityDonutChart';
import ErrorAlert from '../components/common/ErrorAlert';
import { LoadingSpinner } from '../components/common/LoadingSkeleton';
import { PageHeader } from '../components/ui/PageHeader';
import { Card, CardHeader, CardBody } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';

export default function AnalyticsPage() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchStats = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await getAlertStats();
      setStats(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) fetchStats();
    });
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) {
    return <LoadingSpinner text="Computing behavioral analytics & timeline series..." size="lg" />;
  }

  if (error) {
    return <ErrorAlert title="Analytics Load Error" message={error} onRetry={fetchStats} />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence & Analytics"
        subtitle="Longitudinal anomaly patterns and risk cluster breakdowns"
        badge={
          <Badge variant="teal" size="sm" mono>
            Aggregations
          </Badge>
        }
        actions={
          <Button variant="secondary" size="sm" icon={RefreshCw} onClick={fetchStats}>
            Refresh
          </Button>
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Temporal Threat Spike Distribution"
            subtitle="Daily frequency of multivariate outliers identified in evaluation split"
          />
          <CardBody>
            <AlertTrendChart data={stats?.alerts_by_date || []} />
          </CardBody>
        </Card>

        <Card>
          <CardHeader
            title="Threat Severity Partition"
            subtitle="Proportion of alerts requiring immediate Tier 2 escalation"
          />
          <CardBody>
            <SeverityDonutChart stats={stats} />
          </CardBody>
        </Card>
      </div>
    </div>
  );
}

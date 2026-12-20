import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { cancelReport, listReports, startReport } from './reports';
import type { ReportRequest } from './types/ReportRequest';

// Query hooks of the reports (ADR-045).

/** Polling interval of the reports list while one runs. */
export const REPORT_POLL_MS = 500;

export const reportKeys = {
  list: (id: string) => ['sessions', 'detail', id, 'reports'] as const,
};

/** Reports of the session, polled while one of them runs. */
export function useSessionReports(sessionId: string, enabled = true) {
  return useQuery({
    queryKey: reportKeys.list(sessionId),
    queryFn: ({ signal }) => listReports(sessionId, signal),
    enabled,
    refetchInterval: (q) => (q.state.data?.some((j) => j.state === 'running') === true ? REPORT_POLL_MS : false),
  });
}

export function useStartReport(sessionId: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (request: ReportRequest) => startReport(sessionId, request),
    onSuccess: () => client.invalidateQueries({ queryKey: reportKeys.list(sessionId) }),
  });
}

export function useCancelReport(sessionId: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (jobId: string) => cancelReport(jobId),
    onSettled: () => client.invalidateQueries({ queryKey: reportKeys.list(sessionId) }),
  });
}

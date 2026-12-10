import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { deleteExportFile, listExportFiles } from './exportFiles';

// Query hooks of the files of the exports folder (Settings > Exported files).

export const exportFileKeys = {
  all: ['export-files'] as const,
};

export function useExportFiles() {
  return useQuery({
    queryKey: exportFileKeys.all,
    queryFn: ({ signal }) => listExportFiles(signal),
  });
}

/** Deletes a file, then reloads the list (also after a failure: the file may be gone). */
export function useDeleteExportFile() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (name: string) => deleteExportFile(name),
    onSettled: () => client.invalidateQueries({ queryKey: exportFileKeys.all }),
  });
}

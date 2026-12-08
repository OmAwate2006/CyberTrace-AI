/**
 * Filter investigations safely using only fields returned by the backend Investigation API:
 * id, title, description, severity, status, lead_investigator.
 */
export function filterInvestigations(
  investigations,
  { searchTerm = '', severityFilter = 'ALL', statusFilter = 'ALL' } = {}
) {
  if (!Array.isArray(investigations)) return [];

  const q = String(searchTerm ?? '').trim().toLowerCase();
  const sevTarget = String(severityFilter ?? 'ALL').toUpperCase();
  const statusTarget = String(statusFilter ?? 'ALL').toLowerCase();

  return investigations.filter((item) => {
    if (!item || typeof item !== 'object') return false;

    const searchableFields = [
      item.id,
      item.title,
      item.description,
      item.status,
      item.severity,
      item.lead_investigator,
    ];
    const matchesSearch =
      !q ||
      searchableFields.some((val) =>
        String(val ?? '')
          .toLowerCase()
          .includes(q)
      );

    const itemSeverity = String(item.severity ?? '').toUpperCase();
    const matchesSeverity = sevTarget === 'ALL' || itemSeverity === sevTarget;

  const itemStatus = String(item.status ?? '').toLowerCase();
  const matchesStatus = statusTarget === 'all' || itemStatus.includes(statusTarget);

    return matchesSearch && matchesSeverity && matchesStatus;
  });
}

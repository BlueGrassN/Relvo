import { useRoutePathOptions } from '../../app/plugins';
import { Users } from 'lucide-react';
import { Panel, usePanel } from '../../components/shared/Panel';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  listMembers,
  nodeErrorKey,
  replaceMembers,
  type NodeGroupMemberDto,
  type NodeGroupResponse,
  type NodeResponse,
} from './api';
import { useGroupMemberPicker } from './useGroupMemberPicker';

interface MemberRow {
  nodeId: string;
  nodeName?: string;
  weight: string;
  priority: string;
  isBackup: boolean;
}

function toRows(members: readonly NodeGroupMemberDto[]): MemberRow[] {
  return members.map((m) => ({
    nodeId: m.node_id,
    weight: String(m.weight),
    priority: String(m.priority),
    isBackup: m.is_backup,
  }));
}

interface GroupMembersRead { members: NodeGroupMemberDto[]; ticket: symbol }

export function groupMembersReadOptions(groupId: string, openingId: string, ticket: symbol) {
  return {
    queryKey: ['node-groups', groupId, 'members', 'editor', openingId] as const,
    // The adapter cannot abort transport. Keep the same in-flight read
    // across Strict Mode resubscription; a new opening has its own key.
    queryFn: async (): Promise<GroupMembersRead> => {
      const members = await listMembers(groupId);
      if (!Array.isArray(members) || members.some((member) => member?.group_id !== groupId)) {
        throw new Error('Unexpected group membership response');
      }
      return { members, ticket };
    },
    retry: false,
    gcTime: 0,
  } as const;
}

/**
 * Replace-all members editor: pick nodes from a manually browsed page,
 * tune `weight` (>0, backend-validated) / `priority` /
 * `is_backup` per row, then save with one `PUT …/members`.
 * No optimistic update — server bumps member config versions.
 */
export function GroupMembersEditor({
  group,
  onClose,
  onSaved,
  joining,
}: {
  group: Pick<NodeGroupResponse, 'id' | 'name'>;
  onClose: () => void;
  onSaved: (hasMembers: boolean) => void;
  joining: NodeResponse | null;
}) {
  const { t } = useTranslation('nodes');
  const { t: tCommon } = useTranslation('common');
  const queryClient = useQueryClient();
  const policy = useRoutePathOptions().pathEditor?.membership;
  const panel = usePanel(onClose);
  const openingId = useId();
  const [ticket] = useState(() => Symbol());
  const [rows, setRows] = useState<MemberRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const active = useRef(false);
  useLayoutEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);

  const membersOptions = groupMembersReadOptions(group.id, openingId, ticket);
  const membersQuery = useQuery(membersOptions);
  const picker = useGroupMemberPicker(group.id, openingId);
  const nodeNames = useMemo(() => new Map(picker.data?.items.map(({ id, name }) => [id, name] as const)), [picker.data]);

  // Null is a draft not yet initialized by this opening's read.
  // A confirmed empty group is [], and subsequent reads keep the draft.
  const snapshot = membersQuery.isSuccess && !membersQuery.isPlaceholderData
    && membersQuery.data.ticket === ticket ? membersQuery.data.members : null;
  useEffect(() => {
    if (snapshot === null) return;
    setRows((current) => {
      const draft = current ?? toRows(snapshot);
      // A join action prepares a draft only after reading all current members.
      // The explicit Save still controls the replace-all request.
      if (current === null && joining && !draft.some(row => row.nodeId === joining.id)) {
        draft.push({ nodeId: joining.id, nodeName: joining.name, weight: '100', priority: '0', isBackup: false });
      }
      if (!draft.some(({ nodeId, nodeName }) => nodeNames.has(nodeId) && nodeNames.get(nodeId) !== nodeName)) return draft;
      // Remember names on these rows only, not on every visited page.
      return draft.map((row) => ({ ...row, nodeName: nodeNames.get(row.nodeId) ?? row.nodeName }));
    });
  }, [snapshot, nodeNames, joining]);

  const mutation = useMutation({
    mutationFn: (members: NodeGroupMemberDto[]) => replaceMembers(group.id, members),
    onSuccess: (saved) => {
      void queryClient.invalidateQueries({ queryKey: ['node-groups'] });
      void queryClient.invalidateQueries({ queryKey: ['nodes'] });
      void queryClient.invalidateQueries({ queryKey: ['group-members'] });
      if (active.current) panel.finish(() => {
        onSaved(Array.isArray(saved) && saved.some((row) => row.group_id === group.id));
        onClose();
      });
    },
    onError: (err) => { if (active.current) setError(t(nodeErrorKey(err))); },
  });

  const nodeOptions = picker.data?.items ?? [];
  const usedIds = useMemo(() => new Set(rows?.map((r) => r.nodeId)), [rows]);
  const editRows = (edit: (current: MemberRow[]) => MemberRow[]) => {
    if (active.current) setRows((current) => current === null ? null : edit(current));
  };
  const patchRow = (index: number, patch: Partial<MemberRow>) =>
    editRows((prev) => prev.map((row, i) => (i === index ? { ...row, ...patch } : row)));

  const addMember = (id: string) => {
    const current = picker.currentPage();
    if (!current) return;
    editRows((prev) => {
      const used = new Set(prev.map((row) => row.nodeId));
      const next = current.items.find((node) => node.id === id && !used.has(node.id));
      return next ? [...prev, { nodeId: next.id, nodeName: next.name, weight: '100', priority: '0', isBackup: false }] : prev;
    });
  };
  const retainedChoiceLabel = ({ nodeId, nodeName }: MemberRow) => nodeName !== undefined
    ? t('groups.memberPicker.retainedName', { name: nodeName, id: nodeId })
    : t(picker.data ? 'groups.memberPicker.offPage' : 'groups.memberPicker.retainedId', { id: nodeId });

  const save = () => {
    if (!active.current || rows === null || picker.initialPending || mutation.isPending) return;
    const current = queryClient.getQueryState<GroupMembersRead>(membersOptions.queryKey);
    if (current?.status !== 'success' || current.data?.ticket !== ticket) return;
    setError(null);
    const members: NodeGroupMemberDto[] = [];
    for (const row of rows) {
      const weight = Number(row.weight);
      const priority = Number(row.priority);
      if (!Number.isInteger(weight) || weight <= 0) {
        setError(t('validation.weightPositive'));
        return;
      }
      if (!Number.isInteger(priority)) {
        setError(t('validation.priorityInvalid'));
        return;
      }
      members.push({
        group_id: group.id,
        node_id: row.nodeId,
        weight,
        priority,
        is_backup: row.isBackup,
      });
    }
    const issue = policy && members.map(policy.validate).find(Boolean);
    if (issue) return setError(t(issue));
    if (new Set(members.map((m) => m.node_id)).size !== members.length) {
      setError(t('errors.validation'));
      return;
    }
    mutation.mutate(members);
  };

  const inputClass = 'rv-field';

  const ready = rows !== null && snapshot !== null && !picker.initialPending;
  const pickerButtonClass = 'rv-btn';
  const browse = !!picker.error || picker.page > 1 || picker.canNext || !!picker.q || !!picker.draft || nodeOptions.length > 8;

  return (
    <Panel panel={panel} title={t('groups.membersTitle')} icon={Users}
      subtitle={group.name} busy={mutation.isPending}>
      <div className="rv-panel-body">
        <p className="net-note mb-4">{t('groups.membersReplacedHint')}</p>
        {membersQuery.isError ? (
          <p role="alert" className="text-sm text-danger">{t(nodeErrorKey(membersQuery.error))}</p>
        ) : !ready ? (
          <p className="text-sm text-muted-foreground">…</p>
        ) : (
          <fieldset disabled={mutation.isPending} className="space-y-4">
            {joining && (
              <div className="net-step rounded-xl" role="status">
                {usedIds.has(joining.id) ? <p>{t('groups.inDraft', { name: joining.name })}</p> :
                  <button type="button" className="rv-btn" onClick={() => editRows((current) =>
                    current.some((row) => row.nodeId === joining.id) ? current : [...current, {
                      nodeId: joining.id, nodeName: joining.name, weight: '100', priority: '0', isBackup: false,
                    }])}>{t('groups.include', { name: joining.name })}</button>}
              </div>
            )}
            <form hidden={!browse} className={browse ? "flex flex-wrap items-end gap-2" : undefined} onSubmit={(event) => { event.preventDefault(); picker.search(); }}>
              <label className="block flex-auto text-xs">
                <span className="mb-1 block text-muted-foreground">{t('groups.memberPicker.searchLabel')}</span>
                <input
                  type="search"
                  className={inputClass}
                  value={picker.draft}
                  onChange={(event) => picker.setDraft(event.target.value)}
                />
              </label>
              <button type="submit" className={pickerButtonClass}>{t('groups.memberPicker.search')}</button>
              <button
                type="button"
                className={pickerButtonClass}
                disabled={!picker.draft && !picker.q && picker.page === 1}
                onClick={picker.clear}
              >
                {t('groups.memberPicker.clear')}
              </button>
            </form>
            {(picker.page > 1 || picker.canNext || picker.q) && <div role="group" aria-label={t('groups.memberPicker.paging')} className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted-foreground">{t('groups.memberPicker.page', { page: picker.page })}</span>
              <button type="button" className={pickerButtonClass} disabled={picker.page === 1} onClick={picker.previous}>
                {tCommon('table.previousPage')}
              </button>
              <button type="button" className={pickerButtonClass} disabled={!picker.canNext} onClick={picker.next}>
                {tCommon('table.nextPage')}
              </button>
              {picker.q ? <span className="text-xs text-muted-foreground">{t('groups.memberPicker.appliedName', { q: picker.q })}</span> : null}
            </div>}
            {picker.error ? (
              <p role="alert" className="text-sm text-danger">
                {t('groups.memberPicker.failed', { reason: t(nodeErrorKey(picker.error)) })}
              </p>
            ) : !picker.data ? (
              <p role="status" className="text-xs text-muted-foreground">{t('groups.memberPicker.loading')}</p>
            ) : nodeOptions.length === 0 ? (
              <p role="status" className="text-xs text-muted-foreground">
                {t(picker.q ? 'groups.memberPicker.noMatches' : 'groups.memberPicker.empty')}
              </p>
            ) : null}
            {nodeOptions.some(node => !usedIds.has(node.id)) &&
              <select aria-label={t('actions.addMember')} className="rv-field" value=""
                onChange={event => addMember(event.target.value)}>
                <option value="" disabled>{t('groups.chooseMember')}</option>
                {nodeOptions.filter(node => !usedIds.has(node.id)).map(node =>
                  <option key={node.id} value={node.id}>{node.name} · {t('status.' + node.status)}</option>)}
              </select>}
            {rows.map((row, index) => (
              <div key={`${row.nodeId}-${index}`} className="net-member rv-enter rounded-xl border border-border bg-background p-3">
                <div className="flex items-center justify-between gap-2">
                  <strong><bdi>{nodeNames.get(row.nodeId) ?? retainedChoiceLabel(row)}</bdi></strong>
                  <button type="button"
                    onClick={() => editRows((prev) => prev.filter((_, i) => i !== index))}
                    className="rv-btn rv-danger">{t('actions.removeMember')}</button>
                </div>
                <details className="net-member-advanced" open={error ? true : undefined}>
                  <summary>{t('groups.weightAndPriority')}{row.isBackup && ' · ' + t('fields.isBackup')}</summary>
                  <div className="mt-3 grid grid-cols-2 items-center gap-2">
                    <label className="col-span-2 block text-xs">
                      <span className="mb-1 block text-muted-foreground">{t('columns.name')}</span>
                      <select value={row.nodeId} className={inputClass}
                        disabled={!nodeOptions.length}
                        onChange={event => {
                          const choice = picker.currentPage()?.items.find(node => node.id === event.target.value);
                          if (choice) patchRow(index, { nodeId: choice.id, nodeName: choice.name });
                        }}>
                        {!nodeNames.has(row.nodeId) && <option value={row.nodeId}>{retainedChoiceLabel(row)}</option>}
                        {nodeOptions.map(node => <option key={node.id} value={node.id}
                          disabled={node.id !== row.nodeId && usedIds.has(node.id)}>{node.name}</option>)}
                      </select>
                    </label>
                    <label className="block flex-auto text-xs">
                      <span className="mb-1 block text-muted-foreground">{t('fields.weight')}</span>
                      <input
                        value={row.weight}
                        onChange={(event) => patchRow(index, { weight: event.target.value })}
                        inputMode="numeric"
                        className={inputClass}
                      />
                    </label>
                    <label className="block flex-auto text-xs">
                      <span className="mb-1 block text-muted-foreground">{t('fields.priority')}</span>
                      <input
                        value={row.priority}
                        onChange={(event) => patchRow(index, { priority: event.target.value })}
                        inputMode="numeric"
                        className={inputClass}
                      />
                    </label>
                    <label className="flex items-center gap-1.5 pb-2 text-xs">
                      <input
                        type="checkbox"
                        checked={row.isBackup}
                        onChange={(event) => patchRow(index, { isBackup: event.target.checked,
                          ...(policy && { priority: String(policy.priority(event.target.checked)) }) })}
                        className="h-4 w-4 accent-primary"
                      />
                      {t('fields.isBackup')}
                    </label>
                    {policy && <p className="col-span-full text-xs text-muted-foreground">{t(policy.hintKey)}</p>}
                  </div>
                </details>
              </div>
            ))}
          </fieldset>
        )}
      </div>
      <footer className="rv-panel-foot">
        {error && <p role="alert" className="w-full text-danger">{error}</p>}
        <button type="button" disabled={mutation.isPending} onClick={panel.close} className="rv-btn">
          {tCommon('actions.cancel')}
        </button>
        {ready && (
          <>
            <button type="button" disabled={mutation.isPending || (rows.length === 0 && snapshot.length === 0)} onClick={save} className="rv-btn rv-primary">
              {t('groups.saveMembers')}
            </button>
          </>
        )}
      </footer>
    </Panel>
  );
}

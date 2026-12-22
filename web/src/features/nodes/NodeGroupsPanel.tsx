import { Link } from 'react-router';
import { NetworkSection, useFormIssue } from './NetworkSection';
import { useEditorSubmit } from './useEditorSubmit';
import { EthernetPort, Gauge, FolderTree, ListFilter, Pencil, Trash2, Users } from 'lucide-react';
import { NetworkActions, NetworkEmpty, NetworkTools, NodeTool } from './NetworkTools';
import { Panel, usePanel } from '../../components/shared/Panel';
import { zodResolver } from '@hookform/resolvers/zod';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { FormField } from '../../components/shared/FormField';
import { DataTable, type DataTableColumn } from '../../components/shared/DataTable';
import {
  buildGroupCreate,
  buildGroupUpdate,
  createGroup,
  deleteGroup,
  listGroups,
  nodeErrorKey,
  serverFieldOf,
  stringArrayValue,
  updateGroup,
  type NodeGroupResponse,
  type NodeResponse,
} from './api';
import { ConfirmDialog } from './ConfirmDialog';
import { GroupSourceEditor } from './GroupSourceEditor';
import { GroupMembersEditor } from './GroupMembersEditor';
import { GroupPortsPanel } from './GroupPortsPanel';
import {
  GROUP_BILLING_DIRECTIONS,
  GROUP_MULTIPLIER_MODES,
  GROUP_ROLES,
  groupFormSchema,
  splitLines,
  type GroupFormValues,
} from './schemas';

const inputClass = 'rv-field';

const GROUP_FIELD_MAP: Record<string, keyof GroupFormValues> = {
  name: 'name',
  public_addrs: 'publicAddrs',
  multiplier_bps: 'multiplierBps',
  overhead_factor_bps: 'overheadBps',
};

function groupDefaults(group: NodeGroupResponse | null): GroupFormValues {
  if (!group) {
    return {
      name: '',
      role: 'ingress',
      publicAddrs: '',
      billingDirection: 'both_sum',
      multiplierMode: 'ingress_only',
      multiplierBps: '10000',
      overheadBps: '10000',
      allowPrivateTargets: false,
    };
  }
  return {
    name: group.name,
    role: group.role,
    publicAddrs: stringArrayValue(group.public_addrs).join('\n'),
    billingDirection: group.billing_direction,
    multiplierMode: group.multiplier_mode,
    multiplierBps: String(group.multiplier_bps),
    overheadBps: String(group.overhead_factor_bps),
    allowPrivateTargets: group.allow_private_targets,
  };
}

/**
 * Node-groups tab: server-paginated group list (landed `PageQuery`;
 * groups sort by `name` only), create/edit form, delete confirm,
 * and the replace-all members editor.
 */
export function NodeGroupsPanel({ joining, clearJoining, start, dismissStart }: {
  start: boolean; dismissStart: () => void;
  joining: NodeResponse | null; clearJoining: () => void;
}) {
  const { t } = useTranslation('nodes');
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(20);
  const [sort, setSort] = useState('name');
  const [searchInput, setSearchInput] = useState('');
  const [queryText, setQueryText] = useState('');
  const [sourceGroup, setSourceGroup] = useState<NodeGroupResponse | null>(null);
  const [portsGroup, setPortsGroup] = useState<NodeGroupResponse | null>(null);
  const [editing, setEditing] = useState<NodeGroupResponse | 'create' | null>(null);
  const [membersOpening, setMembersOpening] = useState<{ group: NodeGroupResponse; id: number } | null>(null);
  const [created, setCreated] = useState<NodeGroupResponse | null>(null);
  const [configured, setConfigured] = useState<NodeGroupResponse | null>(null);
  const membersSequence = useRef(0);
  const [deleteTarget, setDeleteTarget] = useState<NodeGroupResponse | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQueryText(searchInput.trim());
      setPage(1);
    }, 300);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const groupsQuery = useQuery({
    queryKey: ['node-groups', page, perPage, queryText, sort],
    queryFn: () =>
      listGroups({ page, per_page: perPage, q: queryText === '' ? undefined : queryText, sort }),
    retry: false,
  });

  const invalidate = () => void queryClient.invalidateQueries({ queryKey: ['node-groups'] });

  const deleteMutation = useMutation({
    mutationFn: (group: NodeGroupResponse) => deleteGroup(group.id),
    onSuccess: () => { setActionError(null); setCreated(null); setConfigured(null); setDeleteTarget(null); invalidate(); },
    onError: (error) => setActionError(t(nodeErrorKey(error))),
  });

  const manage = (group: NodeGroupResponse) => setMembersOpening({ group, id: ++membersSequence.current });
  const initialList = page === 1 && !searchInput && !queryText;
  const firstRun = initialList && groupsQuery.isSuccess && groupsQuery.data.total === 0;
  const closeForm = () => { setEditing(null); if (start) dismissStart(); };
  const columns: DataTableColumn<NodeGroupResponse>[] = [
    {
      key: 'name',
      header: t('groups.name'),
      sortKey: 'name',
      render: (group) => (
        <button type="button" onClick={() => setEditing(group)}
          className="flex items-center gap-3 text-left font-semibold hover:text-primary">
          <span className="net-symbol"><FolderTree size={18} aria-hidden /></span><bdi>{group.name}</bdi>
        </button>
      ),
    },
    {
      key: 'role',
      header: t('fields.role'),
      render: (group) => <span className="rv-badge text-accent">{t(`groups.role.${group.role}`)}</span>,
    },
    {
      key: 'geoDns',
      header: t('groups.addresses'),
      render: (group) => {
        const addrs = stringArrayValue(group.public_addrs);
        return <><span className="net-cell-label">{t('groups.addresses')}</span>
          <bdi className="font-mono text-xs">{addrs.length > 0 ? addrs.join(', ') : '—'}</bdi></>;
      },
    },
    {
      key: 'billing',
      header: t('groups.billing'),
      render: (group) => (
        <>
          <span className="net-cell-label">{t('groups.billing')}</span>
          {t(`groups.billingDirection.${group.billing_direction}`)}
          <p className="text-xs text-muted-foreground">
            {t(`groups.multiplier.${group.multiplier_mode}`)} {group.multiplier_bps === 0
              ? <strong className="text-warning">{t('groups.free')}</strong>
              : '×' + group.multiplier_bps / 10000}
          </p>
        </>
      ),
    },
    {
      key: 'actions',
      header: t('columns.actions'),
      render: (group) => (
        <div className="net-actions" role="group" aria-label={group.name}>
          <button type="button" className="rv-btn net-action-text" onClick={() => manage(group)}>
            <Users aria-hidden />{t('actions.manageMembers')}
          </button>
          <NetworkActions name={group.name}>
            {(group.role === 'ingress' || group.role === 'hybrid') &&
              <NodeTool label={t('sources.title')} icon={ListFilter} action={() => setSourceGroup(group)} />}
            {(group.role === 'ingress' || group.role === 'hybrid') &&
              <NodeTool label={t('ports.title')} icon={EthernetPort} action={() => setPortsGroup(group)} />}
            <NodeTool label={t('actions.editGroup')} icon={Pencil} action={() => setEditing(group)} />
            <NodeTool label={t('actions.deleteGroup')} icon={Trash2} danger disabled={deleteMutation.isPending}
              action={() => { setActionError(null); setDeleteTarget(group); }} />
          </NetworkActions>
        </div>
      ),
    },
  ];

  return (
    <section className="rv-card net-directory rv-enter">
      {!firstRun && !(initialList && groupsQuery.isPending) && <NetworkTools groups value={searchInput} onChange={setSearchInput} onCreate={() => setEditing('create')} />}
      {created ? (
        <div className="net-step" role="status">
          <p>{t('groups.created', { name: created.name })}</p>
          <button type="button" className="rv-btn" onClick={() => manage(created)}>{t('actions.manageMembers')}</button>
        </div>
      ) : configured ? (
        <div className="net-step" role="status">
          <p>{t('groups.ready', { name: configured.name })}</p>
          <button type="button" className="rv-btn" onClick={() => setPortsGroup(configured)}>
            <EthernetPort aria-hidden />{t('ports.title')}
          </button>
          <Link to="/routes?create=1" state={{ ingressGroupId: configured.id }} className="rv-btn">{t('actions.createRoute')}</Link>
        </div>
      ) : joining ? (
        <div className="net-step" role="status">
          <p>{t('groups.join', { name: joining.name })}</p>
          <button type="button" className="rv-btn" onClick={clearJoining}>{t('actions.dismiss')}</button>
        </div>
      ) : null}
      {firstRun ? <div className="rv-empty net-tools net-first">
        <NetworkEmpty groups filtered={false} reset={() => setPage(1)} create={() => setEditing('create')} />
      </div> : <DataTable
        empty={<NetworkEmpty groups filtered={Boolean(queryText || page > 1)}
          reset={() => { setPage(1); setSearchInput(''); }} create={() => setEditing('create')} />}
        selectable={false}
        columns={columns}
        data={groupsQuery.data?.items ?? []}
        rowKey={(group) => group.id}
        page={page}
        perPage={perPage}
        total={groupsQuery.data?.total ?? 0}
        onPageChange={setPage}
        onPerPageChange={(value) => { setPerPage(value); setPage(1); }}
        loading={groupsQuery.isPending}
        error={groupsQuery.isError ? t(nodeErrorKey(groupsQuery.error)) : undefined}
        sort={sort}
        onSortChange={(value) => { setSort(value); setPage(1); }}
      />}

      {sourceGroup && <GroupSourceEditor group={sourceGroup} onClose={() => setSourceGroup(null)} />}
      {portsGroup && <GroupPortsPanel group={portsGroup} onClose={() => setPortsGroup(null)} />}
      {editing !== null || start ? (
        <GroupForm
          group={editing === 'create' ? null : editing}
          onClose={closeForm}
          joining={joining}
          onSaved={(saved) => {
            invalidate();
            closeForm();
            setConfigured(null);
            setCreated(start || editing === 'create' ? saved : null);
            if (start || (joining && editing === 'create')) manage(saved);
          }}
        />
      ) : null}
      {membersOpening ? (
        <GroupMembersEditor
          key={membersOpening.id}
          group={membersOpening.group}
          joining={joining}
          onSaved={(hasMembers) => {
            clearJoining();
            setCreated(null);
            const { group } = membersOpening;
            setConfigured(hasMembers && (group.role === 'ingress' || group.role === 'hybrid') ? group : null);
          }}
          onClose={() => setMembersOpening((current) => current === membersOpening ? null : current)}
        />
      ) : null}

      {deleteTarget ? (
        <ConfirmDialog
          title={t('confirm.deleteGroupTitle')}
          body={t('confirm.deleteGroupBody', { name: deleteTarget.name })}
          confirmLabel={t('actions.deleteGroup')}
          pending={deleteMutation.isPending}
          error={actionError}
          onConfirm={() => deleteMutation.mutate(deleteTarget)}
          onCancel={() => setDeleteTarget(null)}
        />
      ) : null}
    </section>
  );
}

function GroupForm({
  group,
  onClose,
  onSaved,
  joining,
}: {
  group: NodeGroupResponse | null;
  onClose: () => void;
  onSaved: (saved: NodeGroupResponse) => void;
  joining: NodeResponse | null;
}) {
  const { t } = useTranslation('nodes');
  const { t: tCommon } = useTranslation('common');
  const schema = useMemo(() => groupFormSchema((key) => t(key)), [t]);
  const panel = usePanel(onClose);
  const { formRef, reveal } = useFormIssue();
  const suggested = joining && !group ? stringArrayValue(joining.public_addrs)[0] : null;
  const form = useForm<GroupFormValues>({
    resolver: zodResolver(schema),
    defaultValues: {
      ...groupDefaults(group),
      ...(!group && joining ? { name: joining.name } : {}),
    },
    mode: 'onBlur',
  });
  const { register, handleSubmit, setError, formState: { errors } } = form;

  const mutation = useMutation({
    mutationFn: ({ values, confirmed }: { values: GroupFormValues; confirmed: boolean }) => {
      const confirmation = confirmed ? { confirm_free_rate: true } : {};
      return group ? updateGroup(group.id, { ...buildGroupUpdate(values), ...confirmation })
        : createGroup({ ...buildGroupCreate(values), ...confirmation });
    },
    onSuccess: (saved) => panel.finish(() => onSaved(saved)),
    onError: (error) => {
      reveal();
      const field = serverFieldOf(error);
      const mapped = field ? GROUP_FIELD_MAP[field] : undefined;
      if (mapped) setError(mapped, { type: 'server', message: t(nodeErrorKey(error)) }, { shouldFocus: true });
    },
  });

  const { submit, busy } = useEditorSubmit(handleSubmit, (values) => {
    const free = Number(values.multiplierBps.trim()) === 0;
    if (free && !window.confirm(t('groups.confirmFree'))) return;
    return mutation.mutateAsync({ values, confirmed: free });
  }, reveal);

  return (
    <Panel panel={panel} title={group ? t('groups.editTitle') : t('groups.createTitle')}
      subtitle={group?.name} icon={FolderTree} busy={busy}>
      <form ref={formRef} id="group-editor" onSubmit={(event) => void submit(event)} noValidate className="rv-panel-body space-y-5">
        <FormField id="group-name" label={t('groups.name')} error={errors.name?.message}>
          <input id="group-name" placeholder={t('groups.sample')} data-initial-focus {...register('name')} disabled={busy} className={inputClass} aria-invalid={errors.name ? true : undefined} />
        </FormField>
        <FormField id="group-role" hint={t('groups.roleHint')} label={t('fields.role')} error={errors.role?.message}>
          <select id="group-role" {...register('role')} disabled={busy} className={inputClass}>
            {GROUP_ROLES.map((value) => (
              <option key={value} value={value}>{t(`groups.role.${value}`)}</option>
            ))}
          </select>
        </FormField>
        <FormField id="group-geodns" hint={t('groups.geoHint')} label={t('groups.geoDns')} error={errors.publicAddrs?.message}>
          <textarea id="group-geodns" {...register('publicAddrs')} rows={1} placeholder="edge.example.com" disabled={busy} className={`${inputClass} font-mono`} />
        </FormField>
        {suggested && <button type="button" className="rv-btn max-w-full" disabled={busy}
          onClick={() => {
            const current = splitLines(form.getValues('publicAddrs'));
            form.setValue('publicAddrs', [...new Set([...current, suggested])].join('\n'), { shouldDirty: true });
          }}>{t('groups.addPublic', { address: suggested })}</button>}
        <NetworkSection icon={Gauge} title={t('groups.advanced')}>
          <FormField id="group-billing" label={t('groups.billing')} error={errors.billingDirection?.message}>
            <select id="group-billing" {...register('billingDirection')} disabled={busy} className={inputClass}>
              {GROUP_BILLING_DIRECTIONS.map((value) => (
                <option key={value} value={value}>{t(`groups.billingDirection.${value}`)}</option>
              ))}
            </select>
          </FormField>
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField id="group-mode" label={t('fields.multiplierMode')} error={errors.multiplierMode?.message}>
              <select id="group-mode" {...register('multiplierMode')} disabled={busy} className={inputClass}>
                {GROUP_MULTIPLIER_MODES.map((value) => (
                  <option key={value} value={value}>{t(`groups.multiplier.${value}`)}</option>
                ))}
              </select>
            </FormField>
            <FormField id="group-mult-bps" label={t('fields.multiplierBps')} error={errors.multiplierBps?.message}>
              <input id="group-mult-bps" {...register('multiplierBps')} inputMode="numeric" disabled={busy} className={inputClass} aria-invalid={errors.multiplierBps ? true : undefined} />
            </FormField>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField id="group-overhead" label={t('fields.overheadBps')} error={errors.overheadBps?.message}>
              <input id="group-overhead" {...register('overheadBps')} inputMode="numeric" disabled={busy} className={inputClass} aria-invalid={errors.overheadBps ? true : undefined} />
            </FormField>
            <label className="flex items-center gap-2 pt-6 text-sm">
              <input type="checkbox" {...register('allowPrivateTargets')} disabled={busy} className="h-4 w-4 accent-primary" />
              {t('fields.allowPrivate')}
            </label>
          </div>
        </NetworkSection>
        {mutation.isError && !Object.values(errors).some((e) => e?.type === 'server') ? (
          <p role="alert" className="text-sm text-danger">{t(nodeErrorKey(mutation.error))}</p>
        ) : null}
      </form>
      <footer className="rv-panel-foot">
        <button type="button" onClick={panel.close} disabled={busy} className="rv-btn">
          {tCommon('actions.cancel')}
        </button>
        <button form="group-editor" type="submit" disabled={busy} className="rv-btn rv-primary">
          {t(group ? 'actions.save' : 'actions.createGroup')}
        </button>
      </footer>
    </Panel>
  );
}

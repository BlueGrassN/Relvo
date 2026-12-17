import { CircleCheck, FolderTree, RefreshCw, Check, Copy, KeyRound, Route, Waypoints } from 'lucide-react';
import { SetupSteps } from './NetworkTools';
import { Panel, usePanel } from '../../components/shared/Panel';
import { useQuery } from '@tanstack/react-query';
import { useContext, useEffect, useEffectEvent, useLayoutEffect, useRef, useState } from 'react';
import { useSession } from '../auth/useSession';
import { enrollIdentity } from './enrollIdentity';
import { useTranslation } from 'react-i18next';
import { getNode, type NodeResponse, issueEnrollToken, nodeErrorKey, type EnrollTokenResponse } from './api';
import { enrollFormSchema, type EnrollFormValues } from './schemas';
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { useNavigate } from 'react-router';
import { EnrollmentGuideContext } from './enrollmentGuide';
import { managedEndpoint, managedListener, managedRequest } from './managed';
import { ListenerGuide } from './ListenerGuide';

interface Props {
  created?: boolean;
  address: string;
  node: NodeResponse;
  onClose: () => void;
  onJoin: (node: NodeResponse) => void;
}

export function EnrollTokenDialog(props: Props) {
  const { status, error, me } = useSession();
  if (status !== 'authenticated' || error || me?.role !== 'super_admin') return null;
  const actor = JSON.stringify([me.user_id, me.tenant_id, me.role, me.auth_method, me.scopes]);
  return <EnrollmentStatus key={actor + props.node.id} {...props} actor={actor} />;
}

function EnrollmentStatus({ actor, ...props }: Props & { actor: string }) {
  const nodeId = props.node.id;
  const [attempted, setAttempted] = useState(false);
  const status = useQuery({
    queryKey: ['nodes', 'install', actor, nodeId],
    queryFn: async () => {
      const result = await getNode(nodeId);
      if (result.id !== nodeId) throw new Error('Unexpected node');
      return result;
    },
    refetchInterval: 10_000,
    retry: false,
    gcTime: 0,
  });
  const latest = status.isSuccess && !status.isPlaceholderData ? status.data : undefined;
  const identity = latest ? enrollIdentity(latest) : null;

  // Discard the old subtree at render time, including its copy callbacks.
  // A change back to the original address still opens a fresh component.
  return <EnrollmentReceipt key={JSON.stringify([identity, props.address, latest?.status === 'online'])} {...props}
    current={latest} previousAttempt={attempted} onAttempt={() => setAttempted(true)}
    fetching={status.isFetching} error={status.error}
    refresh={async () => {
      const result = await status.refetch();
      return !!identity && result.isSuccess && enrollIdentity(result.data) === identity;
    }} />;
}

function EnrollmentReceipt({ node, address, current, onClose, onJoin, created, previousAttempt, onAttempt, fetching, error, refresh }: Props & {
  current?: NodeResponse;
  previousAttempt: boolean;
  onAttempt: () => void;
  fetching: boolean;
  error: unknown;
  refresh: () => Promise<boolean>;
}) {
  const navigate = useNavigate();
  const online = current?.status === 'online';
  const connected = online && node.status !== 'online';
  const [invalidated, setInvalidated] = useState(previousAttempt);
  const endpoint = managedEndpoint(current?.tunnel_endpoint);
  const install = useContext(EnrollmentGuideContext);
  const InstallGuide = install?.Guide;
  const installGuide = InstallGuide && <InstallGuide listener={endpoint ? managedListener(endpoint) : undefined} />;
  const unassigned = managedRequest(current?.tunnel_endpoint) && !endpoint;
  const registered = Boolean(current?.ed25519_pubkey || online);
  const [reissue, setReissue] = useState(false);
  const guideOnly = registered && !reissue;
  const enrolled = registered && !node.ed25519_pubkey && previousAttempt;
  const { t } = useTranslation('nodes');
  const [issued, setIssued] = useState<EnrollTokenResponse | null>(null);
  const [copied, setCopied] = useState<'command' | 'token' | null>(null);
  const [copyFailed, setCopyFailed] = useState(false);
  const [now, setNow] = useState(() => Date.now());

  const { register, handleSubmit, formState: { errors } } = useForm<EnrollFormValues>({
    resolver: zodResolver(enrollFormSchema((key) => t(key))),
    defaultValues: { ttlSecs: '' },
  });

  // Keep one-time material out of both the query and mutation caches.
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const mounted = useRef(false);
  const active = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  useEffect(() => {
    if (!issued) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [issued]);

  const panel = usePanel(onClose);
  const close = () => {
    setIssued(null);
    setCopied(null);
    panel.close();
  };

  const copy = async (kind: 'command' | 'token') => {
    if (!mounted.current || !issued || !(Date.parse(issued.expires_at) > Date.now())) return;
    const text = kind === 'command' ? issued.install_command : issued.token;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(kind);
      setCopyFailed(false);
    } catch {
      setCopyFailed(true);
      setCopied(null);
    }
  };

  async function issue(ttlSecs?: number) {
    if (!mounted.current || active.current || connected || !current || fetching || guideOnly || unassigned) return;
    active.current = true;
    onAttempt();
    setInvalidated(false);
    setFailed(null);
    setPending(true);
    setIssued(null);
    setCopyFailed(false);
    setCopied(null);
    try {
      const receipt = await issueEnrollToken(current.id, ttlSecs);
      // A listener can change while the issuance request is in flight.
      if (!mounted.current || !await refresh() || !mounted.current) return;
      if (!receipt.install_command?.trim() || receipt.install_command.trimStart().startsWith('#')
        || !receipt.token?.trim() || receipt.install_command.includes(receipt.token)) {
        setFailed('token.invalidCommand');
        return;
      }
      setNow(Date.now());
      setIssued(receipt);
    } catch (reason) {
      if (mounted.current) setFailed(nodeErrorKey(reason));
    } finally {
      active.current = false;
      if (mounted.current) setPending(false);
    }
  }
  const submit = handleSubmit(values => issue(values.ttlSecs.trim() ? Number(values.ttlSecs) : undefined));

  // Issue once after fetching the saved listener. StrictMode may replay this
  // effect, so issue() takes the in-flight lock before its first await.
  const generate = useEffectEvent(() => void issue());
  const autoIssue = created && !previousAttempt && current?.origin === 'local'
    && !registered && !unassigned && !fetching && enrollIdentity(node) === enrollIdentity(current);
  useEffect(() => {
    if (autoIssue) generate();
  }, [autoIssue]);

  const remainingSecs = issued ? Math.max(0, Math.floor((Date.parse(issued.expires_at) - now) / 1000)) : 0;
  const expiresText = `${Math.floor(remainingSecs / 60)}:${String(remainingSecs % 60).padStart(2, '0')}`;

  return (
    <Panel panel={{ ...panel, close }} icon={connected ? CircleCheck : KeyRound} busy={pending}
      title={t(connected ? 'setup.connected' : guideOnly && endpoint && !enrolled ? 'setup.syncTitle' : 'token.title')}
      subtitle={current?.name ?? node.name}>
      {connected ? (
        <div className="rv-panel-body space-y-5">
          <SetupSteps step={3} />
          <p role="status" className="net-note">{t(endpoint ? 'setup.next' : 'token.online')}</p>
          {endpoint && <button type="button" className="net-edit" disabled={pending || fetching}
            onClick={() => panel.finish(() => { onClose(); void navigate('/routes?open=paths'); })}>
            <Waypoints size={16} aria-hidden />{t('setup.openPaths')}
          </button>}
        </div>
      ) : issued ? (
        <div className="rv-panel-body rv-enter space-y-4">
          {!registered && <SetupSteps step={2} />}
          <p className="text-sm wrap-anywhere">{t('token.address')} <bdi className="font-mono">{address}</bdi></p>
          {endpoint && <ListenerGuide endpoint={endpoint} existing={registered} created={created} />}
          {remainingSecs > 0 && <>
            <p role="alert" className="text-sm">{t('token.onceWarning')}</p>
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="rv-label">{t('token.installCommand')}</span>
                <button type="button" onClick={() => void copy('command')} className="rv-btn rv-primary" aria-live="polite">
                  {copied === 'command' ? <Check aria-hidden /> : <Copy aria-hidden />}
                  {t(copied === 'command' ? 'actions.copied' : 'actions.copyCommand')}
                </button>
              </div>
              <code dir="ltr" className="block max-h-32 overflow-auto rounded-xl bg-background p-3 text-xs break-all whitespace-pre-wrap select-all">
                {issued.install_command}
              </code>
            </div>
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="rv-label">{t('token.tokenLabel')}</span>
                <button type="button" className="rv-btn net-copy" onClick={() => void copy('token')} aria-live="polite">
                  {copied === 'token' ? <Check aria-hidden /> : <Copy aria-hidden />}
                  {t(copied === 'token' ? 'actions.copied' : 'actions.copyToken')}
                </button>
              </div>
              <code dir="ltr" className="block rounded-xl bg-background p-3 text-xs break-all select-all">{issued.token}</code>
            </div>
            {installGuide && <details className="net-optional space-y-2">
              <summary>{t('token.offline')}</summary>
              {installGuide}
            </details>}
            {copyFailed && <p role="alert" className="text-danger">{t('token.copyFailed')}</p>}
          </>}
          <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
            <span className="text-muted-foreground tabular-nums" role="timer">
              {remainingSecs > 0 ? t('token.remaining', { time: expiresText }) : t('token.expired')}
            </span>
            <button type="button" id="regenerate-command" className="rv-btn" disabled={pending || fetching} onClick={() => void submit()}>
              {t('token.regenerate')}
            </button>
          </div>
        </div>
      ) : (
        <form id="enroll-form" noValidate onSubmit={(event) => void submit(event)} className="rv-panel-body space-y-5">
          {current && !registered && <SetupSteps step={2} />}
          {enrolled && <p role="status" className="net-note">{t('token.registered', { address })}</p>}
          {invalidated && current && !enrolled && <p role="alert" className="net-note">{t('token.changed')}</p>}
          {unassigned && <p role="alert" className="text-danger">{t('setup.unassigned')}</p>}
          {endpoint && !enrolled && <ListenerGuide key={endpoint.port + endpoint.addr} endpoint={endpoint} existing={registered} created={created} />}
          {guideOnly ? (
            <>
              {!endpoint && !enrolled && <p>{t('token.existing')}</p>}
              <button type="button" className="rv-btn text-xs" onClick={() => setReissue(true)}>{t('setup.reissue')}</button>
            </>
          ) : current && !unassigned && <>
          <p>{t(pending ? 'token.generating' : registered ? 'token.existing' : 'token.prepare')}</p>
          <details className="net-optional space-y-2" open={errors.ttlSecs ? true : undefined}>
            <summary>{t('token.adjust')}</summary>
            <label htmlFor="enroll-ttl" className="rv-label">{t('token.ttlLabel')}</label>
            <input id="enroll-ttl" {...register('ttlSecs')} inputMode="numeric" placeholder="900"
              disabled={pending} autoComplete="off" className="rv-field" aria-invalid={!!errors.ttlSecs}
              aria-describedby="enroll-hint" />
            <p className="text-xs text-muted-foreground" id="enroll-hint">{t('token.ttlHint')}</p>
            {errors.ttlSecs && <p role="alert" className="text-danger">{errors.ttlSecs.message}</p>}
          </details>
          </>}
          {failed && <p role="alert" className="text-danger">{t(failed)}</p>}
        </form>
      )}
      <footer className="rv-panel-foot">
        <div className="net-install-state" role="status">
          <span className="rv-badge net-status" data-status={current?.status}>
            {current ? t(current.status === 'offline' && !registered
              ? 'status.pending' : `status.${current.status}`) : t(error ? 'token.unknown' : 'token.checking')}
          </span>
          <button type="button" className="rv-btn text-xs" disabled={fetching} onClick={() => void refresh()}>
            <RefreshCw aria-hidden />{t('actions.refresh')}
          </button>
          {(error || !connected && (issued || registered)) && <p className="text-xs text-muted-foreground basis-full">
            {error ? t(nodeErrorKey(error)) : t(online ? endpoint ? 'setup.online' : 'token.online' : 'token.wait')}
          </p>}
        </div>
        <button type="button" className="rv-btn" onClick={close} disabled={pending}>{t('actions.close')}</button>
        {online && (!connected || !endpoint) && <button type="button" className={endpoint ? 'rv-btn' : 'rv-btn rv-primary'} disabled={pending || fetching}
          onClick={() => {
            setIssued(null);
            panel.finish(() => onJoin(current));
          }}>
          <FolderTree aria-hidden />{t('actions.join')}
        </button>}
        {endpoint && online && !connected && <button type="button" className="rv-btn rv-primary" disabled={pending || fetching}
          onClick={() => { setIssued(null); panel.finish(() => { onClose(); void navigate('/routes?open=paths'); }); }}>
          <Route aria-hidden />{t('setup.openPaths')}
        </button>}
        {connected && endpoint && <button type="button" className="rv-btn rv-primary" disabled={pending || fetching}
          onClick={() => panel.finish(() => {
            onClose();
            void navigate('/routes?create=1', { state: { ingressNodeId: current.id } });
          })}>
          <Route aria-hidden />{t('actions.forward')}
        </button>}
        {current && !connected && !issued && !guideOnly && !unassigned && (
          <button form="enroll-form" type="submit" disabled={pending || fetching} aria-busy={pending} className={online ? 'rv-btn' : 'rv-btn rv-primary'}>
            <KeyRound aria-hidden />{t('token.issue')}
          </button>
        )}
      </footer>
    </Panel>
  );
}

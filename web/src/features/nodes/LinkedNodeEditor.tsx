import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { isUuid } from '../routes/routeValidate';
import { getNode, nodeErrorKey, type NodeResponse } from './api';
import { NodeEditorDrawer } from './NodeEditorDrawer';

/** A setup link may refer to a node outside the current page. Never fall back to creating one. */
export function LinkedNodeEditor({ id, actor, close, configured }: {
  id: string; actor: string; close: () => void; configured: (node: NodeResponse) => void;
}) {
  const { t } = useTranslation('nodes');
  const valid = isUuid(id) && id === id.trim();
  const result = useQuery({
    queryKey: ['node-setup', actor, id], enabled: valid,
    queryFn: async () => {
      const node = await getNode(id);
      if (node.id.toLowerCase() !== id.toLowerCase()) throw new Error('Unexpected node');
      return node;
    },
    retry: false, gcTime: 0, staleTime: Infinity,
  });
  if (valid && result.isSuccess && !result.isPlaceholderData) {
    return <NodeEditorDrawer node={result.data} setup onConfigured={configured} onClose={close} onCreated={configured} />;
  }
  return <div className="net-step">
    {valid && result.isPending ? <p role="status">{t('setup.loading')}</p>
      : <p role="alert">{t(valid ? nodeErrorKey(result.error) : 'errors.notFound')}</p>}
    <button type="button" className="rv-btn" onClick={close}>{t('actions.close')}</button>
  </div>;
}

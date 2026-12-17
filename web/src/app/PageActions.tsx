import { useContext, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { ShellContext } from './shellContext';

/** Place enabled plugin pages next to the actions of their parent page. */
export function PageActions({ parent, children }: { parent: string; children: ReactNode }) {
  const shell = useContext(ShellContext);
  const { t } = useTranslation('common');
  const pages = shell?.pluginPages?.filter(item => item.parentId === parent);
  if (!pages?.length) return children;
  return (
    <div className="flex flex-wrap items-center gap-2">
      {pages.map(({ id, labelKey, path, icon: Icon }) => (
        <Link className="rv-btn" key={id} to={path} state={{ viewMode: shell?.viewMode }}>
          {Icon && <Icon className="rv-nav-icon" />}{t(labelKey)}
        </Link>
      ))}
      {children}
    </div>
  );
}

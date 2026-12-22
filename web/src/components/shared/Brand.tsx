/// <reference types="./BrandAssets" />
import { useSiteIdentity } from '../../app/siteIdentity';
import { useContext } from 'react';
import { ThemeContext } from '../../app/theme';
import icon from '../../assets/brand/relvo-icon.svg?raw';
import darkIcon from '../../assets/brand/relvo-icon-dark.svg?raw';
import logo from '../../assets/brand/relvo-logo.svg?raw';
import darkLogo from '../../assets/brand/relvo-logo-dark.svg?raw';

const svgImage = (source: string) => 'data:image/svg+xml,' + encodeURIComponent(source);
const onLight = { icon: svgImage(icon), logo: svgImage(logo) };
const onDark = { icon: svgImage(darkIcon), logo: svgImage(darkLogo) };

/** The surface in each illustration has a fixed color, independent of the UI. */
export function BrandMark({ inverse = false }: { inverse?: boolean }) {
  const identity = useSiteIdentity();
  return <image href={identity?.icon ?? (inverse ? onDark.icon : onLight.icon)} width="36" height="36" aria-hidden="true" />;
}

interface BrandProps {
  className?: string;
  inverse?: boolean;
  compact?: boolean;
}

export function Brand({ inverse, compact, className = '' }: BrandProps) {
  const theme = useContext(ThemeContext)?.theme;
  const identity = useSiteIdentity();
  if (identity && !compact) {
    return <span className={`rv-brand rv-wordmark ${className}`} title={identity.name}>
      <img src={identity.icon} alt="" width={36} height={36} /><strong>{identity.name}</strong>
    </span>;
  }
  const assets = inverse || theme === 'dark' ? onDark : onLight;
  return (
    <img className={`rv-brand ${className}`} src={identity?.icon ?? (compact ? assets.icon : assets.logo)} alt={identity?.name ?? 'Relvo'}
      width={compact ? 512 : 320} height={compact ? 512 : 100} />
  );
}

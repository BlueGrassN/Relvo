import { useId } from 'react';
import { BrandMark } from '../../components/shared/Brand';

const face = 'M-43-4 -6-22q6-3 12 0L43-4q8 4 0 8L6 22q-6 3-12 0L-43 4q-8-4 0-8Z';

/** A decorative forwarding diagram, independent of measured data. */
export function NetworkIllustration() {
  const id = useId();
  const ref = (part: string) => `url(#${id}-${part})`;
  return (
    <svg className="ov-illustration" viewBox="0 0 400 132" aria-hidden>
      <defs>
        <linearGradient id={id + '-edge'} x1="0" x2="1" y1="0" y2="0">
          <stop stopColor="color-mix(in srgb, var(--primary), white 28%)" />
          <stop offset=".5" stopColor="color-mix(in srgb, var(--primary), white 8%)" />
          <stop offset=".501" stopColor="color-mix(in srgb, var(--primary), black 20%)" />
          <stop offset="1" stopColor="color-mix(in srgb, var(--primary), black 8%)" />
        </linearGradient>
        <linearGradient id={id + '-top'} x1="0" x2=".5" y1="0" y2="1">
          <stop stopColor="color-mix(in srgb, var(--primary), white 65%)" />
          <stop offset="1" stopColor="color-mix(in srgb, var(--primary), white 15%)" />
        </linearGradient>
        <g id={id + '-layer'}>
          <path d="M-47 0v12q0 3 4 5L-6 35q6 3 12 0l37-18q4-2 4-5V0z" fill={ref('edge')} />
          <path d={face}
            fill={ref('top')} stroke="color-mix(in srgb, var(--primary), white 55%)" strokeWidth="1.4" />
          <path d="M-37 13l9 4.5 M-23 20l3 1.5" stroke="color-mix(in srgb, var(--primary), white 77%)" strokeLinecap="round" strokeWidth="2.5" />
          <path d="M17 24l20-10" stroke="color-mix(in srgb, var(--primary), white 47%)" strokeLinecap="round" strokeWidth="2.5" />
        </g>
        <path id={id + '-circuit'} d="M-34 4l-32-15h-37l-25-12h-28M-34 10l-38 19h-66M-57 2h-124M-94 2l-24 12h-32" />
      </defs>
      <g transform="translate(200 72)">
        {[1, -1].map((scale) => (
          <g key={scale} transform={`scale(${scale} 1)`} stroke="currentColor" fill="none">
            <use href={'#' + id + '-circuit'} opacity=".22" strokeWidth="1.5" />
            <use href={'#' + id + '-circuit'} className="ov-packet" strokeLinecap="round" strokeWidth="2" />
            {[[-156, -23], [-138, 29], [-181, 2], [-150, 14]].map(([x, y], i) => (
              <g key={x} transform={`translate(${x} ${y})`} opacity={i === 3 ? '.4' : '.9'}>
                <circle r="7" fill="currentColor" stroke="none" opacity=".14" />
                <circle r="3.5" fill="var(--surface)" strokeWidth="1.6" />
              </g>
            ))}
          </g>
        ))}
        <path d="M-70 20 0-14 70 20 0 54Z" fill="currentColor" opacity=".08" />
        <path d="M-57 19 0-9 57 19 0 47Z" fill="currentColor" opacity=".14" />
        <g className="ov-tower">
          {[2, -16, -34].map((y) => (
            <use key={y} href={'#' + id + '-layer'} y={y} />
          ))}
          <path d={face} transform="translate(0 -34)" fill="white" opacity=".72" />
          <g transform="matrix(.74 .37 -.74 .37 0 -47.3)">
            <BrandMark />
          </g>
        </g>
      </g>
    </svg>
  );
}

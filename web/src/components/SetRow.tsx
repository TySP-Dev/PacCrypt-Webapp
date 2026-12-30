import type { ReactNode } from 'react';
import { Pix, type IconName } from './Pix';

/** One line of a settings card: an icon, what it is, and its control. */
export function SetRow({
  icon,
  title,
  sub,
  children,
}: {
  icon: IconName;
  title: ReactNode;
  sub?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="set">
      <span className="e">
        <Pix id={icon} size={24} />
      </span>
      <div className="grow">
        <b>{title}</b>
        {sub && <span>{sub}</span>}
      </div>
      {children}
    </div>
  );
}

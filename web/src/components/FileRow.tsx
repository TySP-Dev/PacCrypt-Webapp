import type { ReactNode } from 'react';
import { fmtBytes } from '../app/download';
import { Pix, type IconName } from './Pix';

const iconOf = (name: string): IconName =>
  /\.(png|jpe?g|gif|webp)$/i.test(name)
    ? 'image'
    : /\.(ogg|mp3|wav|flac)$/i.test(name)
      ? 'music'
      : /\.(zip|7z|tar|gz)$/i.test(name)
        ? 'zip'
        : 'doc';

/** One file in a list. `file` names it for tests when the shown name is a different one. */
export function FileRow({
  name,
  size,
  file = name,
  ready,
  children,
  below,
  onRemove,
}: {
  name: string;
  size: number;
  file?: string;
  /** A green check: it is in. */
  ready?: boolean;
  /** Buttons and pills on the right. */
  children?: ReactNode;
  below?: ReactNode;
  onRemove?: () => void;
}) {
  return (
    <li data-file={file}>
      <span className={`ic${ready ? ' ready' : ''}`}>
        <Pix id={iconOf(file)} size={24} />
        {ready && (
          <span className="okmark">
            <Pix id="check" />
          </span>
        )}
      </span>
      <div className="grow">
        <div className="n cut" data-tip={name}>
          {name}
        </div>
        <div className="u">{fmtBytes(size)}</div>
        {below}
      </div>
      {children}
      {onRemove && (
        <button className="btn sm ghost" aria-label={`Remove ${file}`} onClick={onRemove}>
          Remove
        </button>
      )}
    </li>
  );
}

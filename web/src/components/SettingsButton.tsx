import { Icon } from '../app/Sprite';

/** Opens a settings panel. The same button everywhere: beside a password field, or with its name in a header. */
export function SettingsButton({
  id,
  open,
  onClick,
  label,
  text,
}: {
  id: string;
  open: boolean;
  onClick: () => void;
  label: string;
  /** Shown beside the icon. Without it the icon stands alone, with a hover tip. */
  text?: string;
}) {
  return (
    <button
      className={`btn sm ghost${text ? '' : ' sq'}`}
      id={id}
      data-tip={text ? undefined : 'Password settings'}
      aria-label={label}
      aria-expanded={open}
      onClick={onClick}
    >
      <Icon id="sliders" small />
      {text}
    </button>
  );
}

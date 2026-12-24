import { copyText } from '../app/clipboard';
import { spaced } from '../features/vault/codes';

/** One big authenticator code with its countdown. */
export function LiveCode({
  id,
  code,
  name,
  children,
}: {
  id?: string;
  code: { code: string; next: string; remaining: number } | null;
  name: string;
  /** Beside the Copy button. */
  children?: React.ReactNode;
}) {
  return (
    <>
      <div className="pw" id={id} data-live-code aria-live="off">
        {code ? spaced(code.code) : '--- ---'}
      </div>
      <div className="row between small dim livecode">
        <span className="cut">{name}</span>
        <span data-left>{code ? `new code in ${code.remaining}s` : ''}</span>
      </div>
      <div className="row wrap livecode">
        <button
          className="btn sm"
          disabled={!code}
          onClick={() =>
            // About to roll over: the next one is more use.
            code &&
            void copyText(code.remaining <= 3 ? code.next : code.code, {
              label: 'Copied the code',
              clearAfterMs: 30_000,
            })
          }
        >
          Copy
        </button>
        {children}
      </div>
    </>
  );
}

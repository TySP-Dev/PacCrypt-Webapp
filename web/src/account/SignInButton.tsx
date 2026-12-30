import { openStart } from './start';

/** Leads to the start screen, where guest data can come along. */
export function SignInButton() {
  return (
    <div className="row wrap">
      <button className="btn sm y" id="goSignUp" onClick={() => void openStart('up')}>
        Create an account
      </button>
      <button className="btn sm" id="goSignIn" onClick={() => void openStart('in')}>
        Sign in
      </button>
    </div>
  );
}

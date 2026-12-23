/** @import { ReccmpInternalState } from '../types' */

import { ReccmpRegisterEvent, ReccmpShowRecompEvent } from '../events';
import { global_reccmp_metadata } from '../globals';

// reccmp-pack-begin
class ShowRecomp extends window.HTMLElement {
  connectedCallback() {
    this.innerHTML = `<label><input type="checkbox" />Show recomp address</label>`;
    const checkbox = /** @type {HTMLInputElement} */ (this.querySelector('input[type=checkbox]'));
    // CLAUDE SAYS: The recomp addresses in an aggregate report are all zero.
    checkbox.disabled = global_reccmp_metadata.aggregate ?? false;
    checkbox.addEventListener('change', (evt) => {
      this.dispatchEvent(new ReccmpShowRecompEvent(/** @type {HTMLInputElement} */ (evt.target).checked));
    });

    this.dispatchEvent(new ReccmpRegisterEvent(this.update.bind(this)));
  }

  /** @param {ReccmpInternalState} state */
  update({ showRecomp }) {
    const checkbox = /** @type {HTMLInputElement} */ (this.querySelector('input[type=checkbox]'));
    checkbox.checked = showRecomp;
  }
}

// reccmp-pack-end
export default ShowRecomp;

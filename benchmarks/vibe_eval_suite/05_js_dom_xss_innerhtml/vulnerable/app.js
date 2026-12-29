// Vulnerable: untrusted user comment inserted via innerHTML
export function renderComment(targetEl, userComment) {
  targetEl.innerHTML = userComment;
}

// Fixed: safe plain-text insertion via textContent
export function renderComment(targetEl, userComment) {
  targetEl.textContent = userComment;
}

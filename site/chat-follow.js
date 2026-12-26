// Keeps the assistant chat scrolled smoothly when new messages arrive.
export class ChatFollow {
  static start(root) {
    if (!root || typeof MutationObserver === "undefined") return;
    const msgs = root.querySelector("#ns-msgs");
    if (!msgs) return;
    const observer = new MutationObserver(() => {
      msgs.scrollTop = msgs.scrollHeight;
    });
    observer.observe(msgs, { childList: true, subtree: true });
  }
}

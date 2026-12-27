// Minimal Chrome MV3 API declarations for extension/src/ (keeps zero @types/chrome bloat).

declare namespace chrome {
  namespace dom {
    function openOrClosedShadowRoot(element: Element): ShadowRoot | null;
  }

  namespace runtime {
    interface MessageSender {
      id?: string;
      url?: string;
      frameId?: number;
      tab?: { id?: number; url?: string; title?: string };
    }

    interface OnMessageEvent {
      addListener(
        callback: (
          message: unknown,
          sender: MessageSender,
          sendResponse: (response?: unknown) => void
        ) => boolean | void
      ): void;
      removeListener(
        callback: (
          message: unknown,
          sender: MessageSender,
          sendResponse: (response?: unknown) => void
        ) => boolean | void
      ): void;
    }

    const id: string | undefined;
    const onMessage: OnMessageEvent;
    function getURL(path: string): string;
    function getManifest(): { version?: string };
  }
}

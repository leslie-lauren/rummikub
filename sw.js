// Service worker for Rummikub turn alerts. It has one job: show an alert when
// the browser's push service delivers one, and open the right game when the
// alert is tapped. It has no fetch handler, so it never serves or caches the page.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

const pages = () => self.clients.matchAll({ type: "window", includeUncontrolled: true });
async function showing(tag) {
  try {
    return await self.registration.getNotifications({ tag });
  } catch (e) {
    return [];
  }
}

self.addEventListener("push", (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch (e) {}
  const code = "string" === typeof data.code ? data.code : "",
    v = Number(data.v) || 0,
    tag = code ? "rmk-" + code : "rmk";
  event.waitUntil(
    (async () => {
      const open = await pages(),
        // The game is on screen and tells the player itself.
        onScreen = !data.test && open.some((page) => "visible" === page.visibilityState),
        // A background tab already raised an alert for this same change.
        repeat = (await showing(tag)).some((n) => n.data && v && n.data.v >= v),
        quiet = onScreen || repeat;
      // Browsers expect every push to show something, so one is always shown;
      // when the player does not need it, it is silent and taken straight down.
      await self.registration.showNotification(data.title || "Rummikub", {
        body: data.body || "",
        tag,
        renotify: !quiet,
        silent: quiet,
        icon: "/icon-192.png",
        badge: "/badge.png",
        data: { code, v, test: !!data.test },
      });
      if (onScreen) for (const n of await showing(tag)) n.close();
      for (const page of open) page.postMessage({ type: "rmk-push", code, v });
    })(),
  );
});

self.addEventListener("notificationclick", (event) => {
  const code = (event.notification.data && event.notification.data.code) || "";
  event.notification.close();
  event.waitUntil(
    (async () => {
      const open = await pages(),
        page = open.find((p) => "visible" === p.visibilityState) || open[0];
      if (page && "focus" in page) {
        page.postMessage({ type: "rmk-open", code });
        try {
          return await page.focus();
        } catch (e) {}
      }
      return self.clients.openWindow(code ? "/?game=" + code : "/");
    })(),
  );
});

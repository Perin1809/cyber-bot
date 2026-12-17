import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import makeWASocket, {
  DisconnectReason,
  fetchLatestBaileysVersion,
  useMultiFileAuthState,
} from "baileys";
import pino from "pino";
import qrcodeTerminal from "qrcode-terminal";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_AUTH_DIR = path.resolve(__dirname, "..", "data", "baileys_auth");

function toWhatsAppJid(target) {
  const cleaned = String(target || "").trim();
  if (!cleaned) {
    throw new Error("Recipient phone number is empty.");
  }
  if (cleaned.includes("@")) {
    return cleaned;
  }
  const digits = cleaned.replace(/\D/g, "");
  if (!digits) {
    throw new Error(`Invalid phone number: ${target}`);
  }
  return `${digits}@s.whatsapp.net`;
}

function isSessionLinked(creds) {
  return Boolean(creds?.registered || creds?.account);
}

async function runBridge({ authOnly, pairPhone, target, messagesFile }) {
  const authDir = process.env.BAILEYS_AUTH_DIR
    ? path.resolve(process.env.BAILEYS_AUTH_DIR)
    : DEFAULT_AUTH_DIR;
  fs.mkdirSync(authDir, { recursive: true });

  const messages = authOnly
    ? []
    : JSON.parse(fs.readFileSync(path.resolve(messagesFile), "utf-8"));

  const { state, saveCreds } = await useMultiFileAuthState(authDir);
  if (!authOnly && !isSessionLinked(state.creds)) {
    console.error(
      "WhatsApp session is not linked yet. Run `node wa_bridge/send.mjs --auth` (or `--pair <digits>`) first."
    );
    process.exit(2);
  }

  if (authOnly && isSessionLinked(state.creds)) {
    console.log("WhatsApp session is already linked.");
    process.exit(0);
  }

  const { version } = await fetchLatestBaileysVersion();
  const logger = pino({ level: "silent" });

  let finished = false;
  let sendingStarted = false;
  let pairingRequested = false;
  const ackWaiters = new Map();

  function waitForServerAck(msgId, timeoutMs = 8000) {
    if (!msgId) return Promise.resolve();
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        ackWaiters.delete(msgId);
        resolve();
      }, timeoutMs);
      ackWaiters.set(msgId, () => {
        clearTimeout(timer);
        ackWaiters.delete(msgId);
        resolve();
      });
    });
  }

  const connect = async () => {
    const sock = makeWASocket({
      version,
      auth: state,
      logger,
      markOnlineOnConnect: false,
    });

    sock.ev.on("creds.update", saveCreds);

    sock.ev.on("messages.update", (updates) => {
      for (const item of updates) {
        const msgId = item?.key?.id;
        const status = item?.update?.status;
        if (msgId && typeof status === "number" && status >= 2) {
          const resolveAck = ackWaiters.get(msgId);
          if (resolveAck) resolveAck();
        }
      }
    });

    sock.ev.on("connection.update", async (update) => {
      const { connection, lastDisconnect, qr } = update;

      if (qr && authOnly) {
        if (pairPhone && !pairingRequested) {
          pairingRequested = true;
          try {
            const digits = String(pairPhone).replace(/\D/g, "");
            const code = await sock.requestPairingCode(digits);
            const formatted = code?.length === 8 ? `${code.slice(0, 4)}-${code.slice(4)}` : code;
            console.log("==================================================");
            console.log(`WHATSAPP PAIRING CODE: ${formatted}`);
            console.log("In WhatsApp: Linked Devices -> Link a Device -> Link with phone number instead");
            console.log("==================================================");
          } catch (err) {
            console.error("Failed to request WhatsApp pairing code:", err);
            process.exit(1);
          }
        } else if (!pairPhone) {
          console.log("\nScan this QR code in WhatsApp -> Linked Devices -> Link a Device:\n");
          qrcodeTerminal.generate(qr, { small: true });
        }
      }

      if (connection === "open" && !sendingStarted) {
        sendingStarted = true;
        if (authOnly) {
          console.log("\nWhatsApp linked successfully! Waiting 3s to save session...");
          await new Promise((r) => setTimeout(r, 3000));
          finished = true;
          sock.end(undefined);
          process.exit(0);
        }

        try {
          const jid = toWhatsAppJid(target);
          const sentIds = [];
          for (const text of messages) {
            if (!String(text || "").trim()) continue;
            const res = await sock.sendMessage(jid, { text: String(text) });
            const msgId = res?.key?.id || `baileys-${sentIds.length + 1}`;
            sentIds.push(msgId);
            await waitForServerAck(res?.key?.id, 8000);
            await new Promise((r) => setTimeout(r, 1000));
          }
          await new Promise((r) => setTimeout(r, 2000));
          finished = true;
          sock.end(undefined);
          console.log(JSON.stringify({ ids: sentIds }));
          process.exit(0);
        } catch (err) {
          console.error("Failed to send WhatsApp message via Baileys:", err);
          finished = true;
          sock.end(undefined);
          process.exit(1);
        }
      }

      if (connection === "close" && !finished) {
        const statusCode = lastDisconnect?.error?.output?.statusCode;
        const shouldReconnect = statusCode !== DisconnectReason.loggedOut;
        if (shouldReconnect) {
          sendingStarted = false;
          setTimeout(() => {
            connect().catch((err) => {
              console.error("Reconnect error:", err);
              process.exit(1);
            });
          }, 1000);
        } else {
          console.error(
            "WhatsApp session logged out. Delete data/baileys_auth and re-link."
          );
          process.exit(1);
        }
      }
    });
  };

  setTimeout(() => {
    if (!finished) {
      console.error("Timed out waiting for WhatsApp connection.");
      process.exit(1);
    }
  }, authOnly ? 300000 : 90000);

  await connect();
}

const args = process.argv.slice(2);
if (args[0] === "--auth") {
  runBridge({ authOnly: true, pairPhone: null }).catch((err) => {
    console.error(err);
    process.exit(1);
  });
} else if (args[0] === "--pair" && args[1]) {
  runBridge({ authOnly: true, pairPhone: args[1] }).catch((err) => {
    console.error(err);
    process.exit(1);
  });
} else if (args.length >= 2) {
  runBridge({ authOnly: false, pairPhone: null, target: args[0], messagesFile: args[1] }).catch((err) => {
    console.error(err);
    process.exit(1);
  });
} else {
  console.error(
    "Usage:\n  node wa_bridge/send.mjs --auth\n  node wa_bridge/send.mjs --pair <phone_digits>\n  node wa_bridge/send.mjs <phone_number> <messages_json_file>"
  );
  process.exit(1);
}

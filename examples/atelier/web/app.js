"use strict";
const $ = (s) => document.querySelector(s);
const all = (s) => [...document.querySelectorAll(s)];
const text = (s, value) => ($(s).textContent = value);
const rules = {
  team: "Équipe",
  reader: "Lecture seule",
  window: "Fenêtre ouverte",
  saved: "Mesure requise",
  A: "Station A",
  B: "Station B",
};
const ops = {
  read: "Lecture",
  record: "Enregistrement",
  open: "Ouverture",
  loop: "Lecture HTTP",
  revoke: "Révocation",
  clear: "Effacement",
};
const names = {
  allow: "Autorisé",
  deny: "Refusé",
  revoked: "Révoqué",
  stored: "Révoqué",
  duplicate: "Déjà révoqué",
  cleared: "Liste effacée",
  full: "Capacité atteinte",
  invalid: "Jeton invalide",
  sensor: "Capteur indisponible",
  error: "Erreur",
  storage: "Stockage indisponible",
};
const nodes = [],
  revoked = new Set();
let current = null,
  busy = false,
  until = 0,
  tour = null,
  connected = false;
const create = (tag, value) => {
  const el = document.createElement(tag);
  el.textContent = value;
  return el;
};
const last = (n) => n.blocks.at(-1).id;
const blocked = (n) => n.blocks.some((b) => revoked.has(b.id));
const temp = (n) => (n / 10).toFixed(1).replace(".", ",") + " °C";
function alertUser(message) {
  text("#alert", message);
  $("#alert").hidden = !message;
}
async function request(action, data = {}) {
  const response = await fetch("/api", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Atelier": "1" },
    body: JSON.stringify({ action, ...data }),
  });
  if (!response.ok)
    throw Error(
      response.status === 400
        ? "Requête refusée. Vérifie le jeton, les droits et la limite de six blocs."
        : response.status === 409
          ? "Une autre opération est en cours."
          : "Liaison indisponible. Résultat inconnu, relis la station avant de réessayer.",
    );
  return response.json();
}
function run(fn) {
  return async () => {
    if (busy) return;
    busy = true;
    alertUser("");
    controls();
    try {
      await fn();
    } catch (e) {
      alertUser(
        e instanceof TypeError
          ? "Communication interrompue. Vérifie la station avant de réessayer."
          : e.message,
      );
    } finally {
      busy = false;
      controls();
    }
  };
}
function controls() {
  for (const b of all("button")) b.disabled = busy;
  for (const b of all("[data-rule],#seal"))
    b.disabled =
      busy ||
      !current ||
      current.sealed ||
      (b.dataset.rule && current.blocks.length >= 6);
  for (const b of all("[data-op],#loop,#revoke"))
    b.disabled = busy || !current || !connected;
  $("#clear").disabled = busy || !connected;
  $("#issue").disabled = busy || !$("fieldset :checked");
  $("#next").disabled = busy || !connected;
}
function drawTree() {
  const tree = $("#tree");
  tree.replaceChildren();
  function branch(parent, depth) {
    for (const node of nodes.filter((n) => n.parent === parent)) {
      const button = create(
        "button",
        node.name + (node.sealed ? " · scellé" : ""),
      );
      button.setAttribute("aria-current", String(node === current));
      button.prepend(
        create("span", depth ? "  ".repeat(depth - 1) + "└" : "●"),
      );
      button.classList.toggle("revoked", blocked(node));
      button.onclick = () => select(node);
      tree.append(button);
      branch(node, depth + 1);
    }
  }
  branch(null, 0);
}
function select(node) {
  current = node;
  drawTree();
  $("#active").hidden = false;
  $("#empty").hidden = true;
  text("#name", node.name);
  text(
    "#meta",
    (node.sealed ? "Scellé" : "Ouvert") + " · " + node.bytes + " o",
  );
  text(
    "#limit",
    node.sealed
      ? "Copie finale. Sceller conserve les mêmes blocs et identifiants de révocation."
      : node.blocks.length === 6
        ? "Limite de six blocs atteinte."
        : "Un enfant conserve toutes les restrictions de son parent.",
  );
  $("#blocks").replaceChildren();
  node.blocks.forEach(({ source, id }, i) => {
    const block = create("details", "");
    block.open = i === node.blocks.length - 1 || i === 0;
    block.append(
      create(
        "summary",
        (i ? "Bloc " + i : "Autorité") +
          " · " +
          id.slice(0, 10) +
          (revoked.has(id) ? " · révoqué" : ""),
      ),
      create("pre", source.trim()),
    );
    $("#blocks").append(block);
  });
  $("#blocks").scrollTop = $("#blocks").scrollHeight;
  controls();
}
async function make(action, data, label, parent = null) {
  if (nodes.length >= 64)
    throw Error(
      "64 jetons dans cet onglet. Exporte tes jetons puis recharge la page.",
    );
  const token = await request(action, data);
  if (action === "inspect" || action === "seal") {
    const previous = nodes.find(
      (n) =>
        n.token === token.token ||
        (token.sealed &&
          n.sealed &&
          n.blocks.length === token.blocks.length &&
          n.blocks.every((b, i) => b.id === token.blocks[i].id)),
    );
    if (previous) {
      select(previous);
      return previous;
    }
  }
  if (action === "inspect") {
    const ancestor = token.blocks.at(-2)?.id;
    parent =
      nodes.find((n) => !n.sealed && last(n) === last(token) && token.sealed) ||
      nodes.find((n) => !n.sealed && last(n) === ancestor) ||
      null;
  }
  const node = { ...token, parent, name: label + " " + (nodes.length + 1) };
  nodes.push(node);
  select(node);
  return node;
}
const issue = (rights) => make("issue", { rights }, "Autorité");
const append = (parent, rule) =>
  make("append", { rule, token: parent.token }, rules[rule], parent);
function save(sealed) {
  if (
    !sealed &&
    !current.sealed &&
    !confirm(
      "Ce fichier permet de déléguer les droits du jeton. Le conserver en privé ?",
    )
  )
    return;
  const a = document.createElement("a");
  a.download =
    "biscuit-" +
    last(current).slice(0, 10) +
    (sealed || current.sealed ? "-sealed" : "-open") +
    ".biscuit";
  a.href = URL.createObjectURL(
    new Blob([sealed ? current.share : current.token], { type: "text/plain" }),
  );
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
$("#issue").onclick = run(() =>
  issue(all("fieldset :checked").map((c) => c.value)),
);
$("fieldset").onchange = controls;
for (const [rule, label] of Object.entries(rules)) {
  const b = create("button", label);
  b.dataset.rule = rule;
  b.onclick = run(() => append(current, rule));
  $("#rules").append(b);
}
$("#seal").onclick = run(() =>
  make("seal", { token: current.token }, "Copie", current),
);
$("#save").onclick = () => save(false);
$("#sealed").onclick = () => save(true);
$("#import").onclick = () => $("#input").click();
$("#input").onchange = run(async () => {
  const file = $("#input").files[0];
  $("#input").value = "";
  if (!file) return;
  if (file.size > 2050) throw Error("Fichier trop grand.");
  await make("inspect", { token: (await file.text()).trim() }, "Import");
});
async function share() {
  const d = await request("transfer", { token: current.share });
  $("#wifi").src = d.wifi;
  $("#url").src = d.url;
  text("#ssid", d.ssid);
  text("#password", d.password);
  text(
    "#sharing",
    current.name +
      " · Tous les droits et restrictions ci-dessous sont transmis.",
  );
  text("#scope", current.blocks.map((b) => b.source.trim()).join("\n"));
  $("#phone").showModal();
}
$("#qr").onclick = run(share);
$("#reader").onclick = run(async () => {
  await issue(["read"]);
  await share();
});
$("#close").onclick = () => $("#phone").close();
$("#phone").onclose = () => {
  for (const id of ["#wifi", "#url"]) $(id).removeAttribute("src");
  text("#password", "");
};
function windowLabel() {
  if (!connected) return text("#window", "État inconnu");
  const seconds = Math.ceil((until - performance.now()) / 1000);
  text(
    "#window",
    seconds > 0 ? "Ouverte · " + seconds + " s" : "Fenêtre fermée",
  );
}
setInterval(windowLabel, 250);
function connection(d, loop) {
  connected = true;
  text("#info", "USB · Station " + d.station);
  $("#info").classList.add("ok");
  text("#station", "Station " + d.station);
  until = performance.now() + d.window;
  windowLabel();
  if (loop) return;
  if (d.fault) text("#entries", "Stockage indisponible. Accès bloqué.");
  else text("#entries", d.entries + " / 16 révocations persistantes");
}
async function board(op, node = current) {
  const token = op === "info" ? "" : op === "clear" ? "CLEAR" : node.share;
  if (
    op === "revoke" &&
    !confirm(
      "Révoquer " +
        node.name +
        " et tous les jetons qui contiennent son dernier bloc, y compris les copies ?",
    )
  )
    return null;
  if (
    op === "clear" &&
    prompt(
      "Tous les jetons révoqués sur la carte pourront servir à nouveau. Saisis CLEAR pour confirmer.",
    ) !== "CLEAR"
  )
    return null;
  let d;
  try {
    d = await request(op, { token });
  } catch (e) {
    connected = false;
    windowLabel();
    $("#result").className = "";
    text("#op", "Liaison interrompue");
    text("#status", "État inconnu");
    text("#detail", "Relis la station avant de réessayer.");
    text("#entries", "Liste indisponible");
    text("#info", "Reconnecter USB");
    $("#info").classList.remove("ok");
    throw e;
  }
  connection(d, op === "loop");
  if (op === "info") return d;
  const status = d.status,
    ok = ["allow", "stored", "cleared", "duplicate"].includes(status);
  if (["stored", "duplicate"].includes(status)) revoked.add(last(node));
  if (status === "cleared") revoked.clear();
  if (current) select(current);
  const title = op === "clear" ? "USB" : node.name;
  const result = names[status] || "Décision inconnue";
  text("#op", title + " · " + ops[op]);
  text("#status", result);
  $("#result").className = ok ? "success" : "failure";
  let detail =
    {
      revoked: "Un bloc de la chaîne est révoqué.",
      stored: "La branche est bloquée, même après redémarrage.",
      duplicate: "Ce bloc est déjà dans la liste.",
      cleared: "Les révocations sont effacées et la fenêtre est fermée.",
      deny: d.failed
        ? "Restriction du jeton non satisfaite."
        : "Le droit demandé est absent.",
    }[status] || "Action non confirmée.";
  if (status === "allow")
    detail =
      op === "open"
        ? "Fenêtre ouverte pour tous les jetons admissibles."
        : temp(d.temp) +
          " · " +
          d.count +
          " mesure(s) en mémoire" +
          (d.count ? " · Dernière enregistrée " + temp(d.last) : "");
  text("#detail", detail);
  const row = create("tr", "");
  for (const value of [
    new Date().toLocaleTimeString("fr-FR"),
    title,
    ops[op],
    result,
    d.us ? (d.us / 1000).toFixed(1) + " ms" : "—",
    d.peak ? d.peak + " o" : "—",
    d.stack + " o",
  ])
    row.append(create("td", value));
  $("#history").prepend(row);
  if ($("#history").children.length > 20) $("#history").lastChild.remove();
  return d;
}
for (const b of all("[data-op]")) b.onclick = run(() => board(b.dataset.op));
for (const op of ["info", "revoke", "clear", "loop"])
  $("#" + op).onclick = run(() => board(op));
$("#leave").onclick = () => {
  tour = null;
  $("#guide").hidden = true;
};
function guide() {
  const { steps, index } = tour;
  const [node, op, , explain] = steps[index];
  text(
    "#step",
    "Étape " + (index + 1) + " / " + steps.length + " · " + node.name,
  );
  text("#instruction", explain);
  text("#next", ops[op] + " · " + node.name + " →");
  $("#guide").hidden = false;
}
$("#tour").onclick = run(async () => {
  $("#guide").hidden = true;
  // Six tour nodes plus the optional independent phone grant.
  if (nodes.length + 7 > 64)
    throw Error("Recharge la page après avoir exporté les jetons à garder.");
  const info = await board("info");
  if (info.entries >= 16 || info.fault)
    throw Error("Vérifie le stockage de la carte avant le parcours.");
  const root = await issue(["read", "record", "open"]);
  const team = await append(root, "team");
  const reader = await append(team, "reader");
  const visitor = await append(reader, "window");
  const sibling = await append(root, "saved");
  const remote = await append(root, info.station === "A" ? "B" : "A");
  tour = {
    index: 0,
    steps: [
      [
        root,
        "read",
        "allow",
        "Lis la température interne de la puce avec les droits de départ.",
      ],
      [
        team,
        "record",
        "allow",
        "L’équipe peut lire et enregistrer. Sauvegarde une mesure en mémoire.",
      ],
      [
        reader,
        "record",
        "deny",
        "Le lecteur a reçu un droit plus étroit. Sa tentative d’écriture doit échouer.",
      ],
      [
        reader,
        "read",
        "allow",
        "Relis le compteur. Le refus précédent ne doit pas l’avoir changé.",
      ],
      [
        remote,
        "read",
        "deny",
        "Ce jeton ne fonctionne que sur l’autre station.",
      ],
      [
        root,
        "open",
        "allow",
        "Ouvre une fenêtre de 30 secondes pour le visiteur.",
      ],
      [
        visitor,
        "read",
        "allow",
        "Utilise le jeton limité à la lecture pendant cette fenêtre.",
      ],
      [
        team,
        "revoke",
        "stored",
        "Révoque la branche Équipe par USB. Cette décision survit au redémarrage.",
      ],
      [
        reader,
        "read",
        "revoked",
        "Le lecteur descend de l’équipe. Sa lecture doit être bloquée.",
      ],
      [
        sibling,
        "read",
        "allow",
        "Cette branche indépendante exige un échantillon enregistré. Elle reste valide.",
      ],
    ],
  };
  select(root);
  $("#reader").hidden = true;
  $("#next").hidden = false;
  guide();
});
$("#next").onclick = run(async () => {
  const [node, op, expected] = tour.steps[tour.index];
  select(node);
  const d = await board(op, node);
  if (!d) return;
  if (tour.index === 6 && d.status === "deny" && !d.window) {
    tour.index--;
    guide();
    return;
  }
  if (
    d.status !== expected &&
    !(expected === "stored" && d.status === "duplicate")
  )
    throw Error(
      "Résultat différent du scénario. Vérifie la décision et l’état de la carte.",
    );
  if (++tour.index === tour.steps.length) {
    text("#step", "Parcours terminé");
    text(
      "#instruction",
      "La branche Équipe reste révoquée. Pour le téléphone, crée un nouveau jeton limité à la lecture. Il fonctionnera aussi après redémarrage.",
    );
    $("#next").hidden = true;
    $("#reader").hidden = false;
  } else guide();
});

controls();
$("#info").click();

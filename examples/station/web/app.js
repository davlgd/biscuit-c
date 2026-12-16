"use strict";
const $ = (id) => document.getElementById(id);
const fr = location.hash !== "#en";
const t = (en, french) => (fr ? french : en);
if (fr) {
  document.documentElement.lang = "fr";
  document.querySelectorAll("[data-fr]").forEach((el) => {
    el.textContent = el.dataset.fr;
  });
  $("lang").textContent = "EN";
}
$("lang").onclick = () => {
  location.hash = fr ? "en" : "fr";
  location.reload();
};

const roles = {
  owner: [t("Owner", "Propriétaire"), t("All actions", "Toutes les actions")],
  team: [t("Team", "Équipe"), t("Read and record", "Lire et enregistrer")],
  reader: [t("Reader", "Lecteur"), t("Read only", "Lecture seule")],
  visitor: [
    t("Visitor", "Visiteur"),
    t("Read during the 30 s window", "Lecture pendant les 30 s d’ouverture"),
  ],
};
const labels = {
  allow: t("Allowed", "Autorisé"),
  deny: t("Denied", "Refusé"),
  revoked: t("Revoked", "Révoqué"),
  error: t("Verification error", "Erreur de vérification"),
  sensor: t("Sensor unavailable", "Capteur indisponible"),
  full: t("Counter full", "Compteur plein"),
};
const tour = [
  [
    "owner",
    "read",
    "allow",
    t(
      "Read the chip temperature with the original grant.",
      "Lire la température de la puce avec les droits d’origine.",
    ),
  ],
  [
    "team",
    "record",
    "allow",
    t(
      "The team inherits the right to save a sample on the board.",
      "L’équipe conserve le droit d’enregistrer un relevé sur la carte.",
    ),
  ],
  [
    "reader",
    "record",
    "deny",
    t(
      "Try to save with a token restricted to reads.",
      "Essayer d’enregistrer avec un jeton limité à la lecture.",
    ),
  ],
  [
    "reader",
    "read",
    "allow",
    t(
      "Read back the sample saved by the team.",
      "Retrouver le relevé de l’équipe avec ce même jeton.",
    ),
  ],
  [
    "visitor",
    "read",
    "deny",
    t(
      "The visitor also needs an open window.",
      "Le visiteur doit en plus attendre l’ouverture d’une fenêtre.",
    ),
  ],
  [
    "owner",
    "open",
    "allow",
    t(
      "Open a 30-second window using the board clock.",
      "Ouvrir une fenêtre de 30 secondes sur l’horloge de la carte.",
    ),
  ],
  [
    "visitor",
    "read",
    "allow",
    t(
      "Try the exact same visitor token before time runs out.",
      "Réessayer avec le même jeton visiteur avant la fin du décompte.",
    ),
  ],
  [
    "owner",
    "revoke",
    "allow",
    t(
      "Revoke the team block and its descendants until reset.",
      "Révoquer le bloc équipe et ses descendants jusqu’au redémarrage.",
    ),
  ],
  [
    "reader",
    "read",
    "revoked",
    t(
      "The reader now inherits the revocation.",
      "Le lecteur hérite de la révocation de l’équipe.",
    ),
  ],
  [
    "owner",
    "read",
    "allow",
    t(
      "The owner still has access.",
      "Le propriétaire peut toujours lire le capteur.",
    ),
  ],
];
let tokens,
  selected = "owner",
  guided = true,
  busy = false,
  step = 0,
  deadline = 0,
  revoked = false;
const controls = document.querySelectorAll("#actions button");
const number = (n) =>
  n.toLocaleString(fr ? "fr-FR" : "en-US", {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  });
function clock() {
  const seconds = Math.max(0, Math.ceil((deadline - performance.now()) / 1000));
  $("clock").textContent = seconds
    ? t("Window ", "Fenêtre ") + seconds + " s"
    : t("Window closed", "Fenêtre fermée");
}
function select(role) {
  selected = role;
  for (const [name, info] of Object.entries(roles)) {
    $(name).setAttribute("aria-pressed", name === role);
    $(name).querySelector("small").textContent =
      revoked && name !== "owner" ? labels.revoked : info[1];
  }
  const chain = Object.keys(roles).slice(
    0,
    Object.keys(roles).indexOf(role) + 1,
  );
  $("proof").textContent =
    t("Sealed token", "Jeton scellé") +
    " · " +
    chain.length +
    t(" block", " bloc") +
    (chain.length > 1 ? "s" : "") +
    " · " +
    tokens[role].hex.length / 2 +
    t(" bytes", " octets");
  $("rules").textContent = chain
    .map((r, i) => "// " + i + " · " + roles[r][0] + "\n" + tokens[r].rule)
    .join("\n\n");
}
function show(status, reason, style = "") {
  $("verdict").className = style;
  $("decision").textContent = status;
  $("explain").textContent = reason;
}
function clearReading() {
  $("temp").textContent = $("saved").textContent = "—";
  $("total").textContent = "";
}
function render() {
  $("guided").setAttribute("aria-pressed", guided);
  $("manual").setAttribute("aria-pressed", !guided);
  $("guide").hidden = !guided;
  $("next").disabled = busy || !tokens || step === tour.length;
  controls.forEach((button) => {
    button.disabled = guided || busy || !tokens;
  });
  document.querySelectorAll("#roles button").forEach((button) => {
    button.disabled = busy;
  });
  $("guided").disabled = $("manual").disabled = busy;
  $("step").textContent =
    t("Step ", "Étape ") +
    Math.min(step + 1, tour.length) +
    " / " +
    tour.length;
  if (step < tour.length) {
    const [role, op, , text] = tour[step];
    $("prompt").textContent = text;
    $("next").textContent = roles[role][0] + " · " + $(op).textContent + " →";
  } else {
    $("prompt").textContent = t(
      "Press RESET on the board and reload this page to start over.",
      "Pour recommencer, appuyer sur RESET sur la carte et recharger cette page.",
    );
    $("next").textContent = t("End", "Fin");
  }
}
function mode(on) {
  guided = on;
  render();
}
function advice(status, op, role) {
  if (status === "revoked")
    return t(
      "The team block is on the board’s revocation list.",
      "Le bloc équipe figure dans la liste de révocation de la carte.",
    );
  if (status === "deny") {
    if (role === "visitor" && op === "read")
      return t(
        "The board clock did not permit this read. Open a new window.",
        "La fenêtre était fermée au moment de la demande. Ouvrir une nouvelle fenêtre.",
      );
    return t(
      "A signed restriction excludes this action. Nothing changed.",
      "Une restriction signée exclut cette action. Aucun changement sur la carte.",
    );
  }
  if (status !== "allow")
    return t(
      "The requested action did not complete.",
      "L’action demandée n’a pas abouti.",
    );
  return {
    read: t(
      "Fresh measurement from the chip.",
      "Nouvelle mesure du capteur interne.",
    ),
    record: t(
      "Sample saved in the board’s RAM.",
      "Relevé enregistré en mémoire sur la carte.",
    ),
    open: revoked
      ? t(
          "Window opened. Revocation still applies.",
          "Fenêtre ouverte. La révocation reste active.",
        )
      : t(
          "The visitor may read for 30 seconds.",
          "Le visiteur peut lire pendant 30 secondes.",
        ),
    revoke: t(
      "The team, reader and visitor are revoked until reset.",
      "Équipe, lecteur et visiteur révoqués jusqu’au redémarrage.",
    ),
  }[op];
}
function log(d, op, role) {
  const line = $("history").insertRow(0);
  [
    new Date().toLocaleTimeString(),
    roles[role][0],
    $(op).textContent,
    labels[d.status],
    number(d.us / 1000) + " ms",
    d.peak + t(" B", " o"),
    d.failed,
  ].forEach((value, i) => {
    const cell = line.insertCell();
    cell.textContent = value;
    if (i === 3) cell.className = d.status === "allow" ? "ok" : "bad";
  });
  if ($("history").rows.length > 12) $("history").deleteRow(-1);
}
async function run(role, op) {
  if (busy) return;
  if (
    op === "revoke" &&
    role === "owner" &&
    !confirm(
      t(
        "Revoke the team until the next hardware reset?",
        "Révoquer l’équipe jusqu’au prochain redémarrage de la carte ?",
      ),
    )
  )
    return;
  busy = true;
  clearReading();
  select(role);
  render();
  try {
    const response = await fetch(op ? "/" + role + "/" + op : "/ping", {
      method: "POST",
      headers: { "X-Station": "1" },
      signal: AbortSignal.timeout(5500),
    });
    if (!response.ok) throw Error();
    const d = await response.json();
    $("link").textContent = t("USB connected", "USB connecté");
    $("link").className = "pill ok";
    deadline = performance.now() + d.window;
    revoked = !!d.revoked;
    clock();
    select(role);
    if (!op) {
      if (revoked || d.window) mode(false);
      show(
        t("Ready", "Station prête"),
        revoked
          ? advice("revoked")
          : t(
              "Each request is verified on the ESP32-C5.",
              "Chaque demande est vérifiée par l’ESP32-C5.",
            ),
      );
      return;
    }
    const allowed = d.status === "allow";
    if (allowed && (op === "read" || op === "record")) {
      $("temp").textContent = number(d.temp / 10);
      $("saved").textContent = d.count
        ? t("Saved ", "Dernier relevé ") + number(d.last / 10) + " °C"
        : t("No sample saved", "Aucun relevé enregistré");
      $("total").textContent = "× " + d.count;
    }
    show(
      labels[d.status] + " · " + roles[role][0],
      advice(d.status, op, role),
      allowed ? "ok" : "bad",
    );
    log(d, op, role);
    if (guided && step < tour.length) {
      if (d.status === tour[step][2]) step++;
      else if (role === "visitor" && d.status === "deny" && step === 6) step--;
      else mode(false);
    }
  } catch {
    $("link").textContent = t("Check USB", "Vérifier USB");
    $("link").className = "pill bad";
    show(
      t("No response", "Aucune réponse"),
      t(
        "Outcome unknown. Check the board before retrying.",
        "Résultat inconnu. Vérifier la carte avant de réessayer.",
      ),
      "bad",
    );
    mode(false);
  } finally {
    busy = false;
    render();
  }
}
async function start() {
  render();
  tokens = await (await fetch("/tokens.json")).json();
  Object.entries(roles).forEach(([name, info], i) => {
    const button = document.createElement("button");
    button.id = name;
    const index = document.createElement("span");
    index.textContent = "0" + i;
    const label = document.createElement("div");
    label.textContent = info[0];
    label.append(document.createElement("small"));
    button.append(index, label);
    button.onclick = () => {
      mode(false);
      select(name);
      clearReading();
      show(
        info[0],
        t(
          "Choose an action to test this token.",
          "Choisir une action pour tester ce jeton.",
        ),
      );
    };
    $("roles").append(button);
  });
  controls.forEach((button) => {
    button.onclick = () => run(selected, button.id);
  });
  $("next").onclick = () => run(tour[step][0], tour[step][1]);
  $("guided").onclick = () => mode(true);
  $("manual").onclick = () => mode(false);
  setInterval(clock, 250);
  await run("owner");
}
start().catch(() =>
  show("USB", t("Reload this page.", "Recharger la page."), "bad"),
);

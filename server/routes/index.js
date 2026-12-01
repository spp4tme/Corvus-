// Routes des modules fonctionnels.
import { Router } from 'express';
import { SftpService } from '../lib/sftp.js';
import { GitService } from '../lib/git.js';
import { MonitorService } from '../lib/monitor.js';
import { ProxyService } from '../lib/proxy.js';
import { PushService } from '../lib/push.js';
import { Notifier } from '../lib/notifications.js';
import { fileRoutes } from './files.js';
import { gitRoutes } from './git.js';
import { monitorRoutes } from './monitor.js';
import { serviceRoutes } from './services.js';
import { claudeRoutes } from './claude.js';
import { systemRoutes } from './system.js';
import { terminalRoutes } from './terminals.js';
import { agentRoutes } from './agents.js';
import { rewindRoutes } from './rewind.js';
import { previewRoutes } from './preview.js';
import { xrayRoutes } from './xray.js';
import { behaviorRoutes } from './behavior.js';
import { Rewind } from '../lib/rewind.js';
import { Behavior } from '../lib/behavior.js';
import { productivityRoutes } from './productivity.js';
import { hostAdminRoutes } from './hostadmin.js';
import { HostAdmin } from '../lib/hostadmin.js';
import { UndoService } from '../lib/undo.js';
import { Users } from '../lib/users.js';
import { hostBarrier } from '../lib/access.js';
import { HostStatus } from '../lib/hoststatus.js';
import { MetricsCollector } from '../lib/metrics.js';
import { CompareService } from '../lib/compare.js';
import { compareRoutes } from './compare.js';
import { CopyService } from '../lib/copy.js';
import { copyRoutes } from './copy.js';
import { automationRoutes } from './automation.js';
import { RunManager } from '../lib/automation/runs.js';
import { Scheduler } from '../lib/automation/scheduler.js';
import { Triggers } from '../lib/automation/triggers.js';
import { PostureService } from '../lib/posture/service.js';
import { postureRoutes } from './posture.js';
import { UpdateService } from '../lib/posture/updates.js';
import { updateRoutes } from './updates.js';
import { FixService } from '../lib/posture/fixes.js';
import { fixRoutes } from './fixes.js';

/** Services instanciés avant le montage des routes (le proxy est monté hors /api). */
export function createServices(ctx) {
  ctx.sftp = new SftpService(ctx);
  ctx.git = new GitService(ctx);
  ctx.copy = new CopyService({ pool: ctx.pool, hosts: ctx.hosts, journal: ctx.journal, config: ctx.config, sftp: ctx.sftp });
  ctx.compare = new CompareService({ sftp: ctx.sftp, hosts: ctx.hosts, journal: ctx.journal });
  ctx.monitor = new MonitorService(ctx);
  ctx.hostAdmin = new HostAdmin({ pool: ctx.pool, hosts: ctx.hosts, journal: ctx.journal });
  ctx.undo = new UndoService({ db: ctx.db, pool: ctx.pool, blobs: ctx.blobs, journal: ctx.journal, hosts: ctx.hosts });
  ctx.hostStatus = new HostStatus({ db: ctx.db, hosts: ctx.hosts, pool: ctx.pool, alerts: ctx.alerts, journal: ctx.journal, intervalSec: ctx.config.hostProbeSec || 60, downAlertMin: ctx.config.hostDownAlertMin });
  ctx.metrics = new MetricsCollector({ db: ctx.db, hosts: ctx.hosts, monitor: ctx.monitor, hostStatus: ctx.hostStatus, intervalSec: ctx.config.metricsIntervalSec || 30 });
  ctx.proxy = new ProxyService({ db: ctx.db, journal: ctx.journal, config: ctx.config });
  ctx.push = new PushService({ db: ctx.db, vault: ctx.vault, config: ctx.config, journal: ctx.journal });
  // Centre de notifications : chaque entrée du journal et chaque alerte, aux comptes qui la verraient dans le journal
  // et l'ont choisie (Réglages → Notifications). Voir lib/notifications.js.
  ctx.notifier = new Notifier({ db: ctx.db, push: ctx.push, users: ctx.users, hosts: ctx.hosts, alerts: ctx.alerts });
  ctx.journal.subscribe((e) => ctx.notifier.fromJournal(e));
  // Boutons proposés dans la notification, selon les droits du compte qui la lit :
  //   « Ouvrir » toujours ; « Acquitter » si le compte est au moins opérateur sur l'hôte (comme la route d'acquittement) ;
  //   « Isoler… » seulement pour une alerte CRITIQUE d'un hôte dont il est administrateur — et il ne fait JAMAIS isoler :
  //   il ouvre l'écran de confirmation de l'application (lien profond).
  ctx.push.actionsFor = (user, n) => {
    const host = n.hostId ? ctx.hosts.find(n.hostId) : null;
    const hostRole = host ? ctx.users.hostRole(user, host) : null;
    const actions = [{ action: 'open', title: 'Ouvrir', url: n.url || (n.sessionId ? '/#/terminal' : (host ? `/#/xray?host=${host.id}` : '/#/journal')) }];
    const alert = n.alertId ? ctx.alerts.open(n.alertId) : null;
    if (alert) {
      const mayAck = host ? Users.atLeast(hostRole, 'operator') && Users.atLeast(user.role, 'operator') : Users.atLeast(user.role, 'operator');
      if (mayAck) actions.push({ action: 'ack', title: 'Acquitter', alertId: alert.id });
      if (alert.severity === 'critical' && host && Users.atLeast(hostRole, 'admin') && Users.atLeast(user.role, 'admin')) {
        actions.push({ action: 'isolate', title: 'Isoler…', url: `/#/xray?host=${host.id}&isolate=1` });
      }
    }
    return actions;
  };
  ctx.notify = (n) => {
    ctx.journal.add({ type: 'terminal', event: 'notify', host: n.hostId ? ctx.hosts.find(n.hostId) : undefined, user: n.owner || null, ip: null, detail: `${n.title} : ${n.body}` });
    // Notification d'un terminal : seulement aux appareils de son propriétaire.
    ctx.notifier.terminal(n).catch(() => {});
  };
}

export function extraRoutes(ctx) {
  const r = Router();
  r.use('/hosts/:id', hostBarrier(ctx)); // seconde barrière : droit sur l'hôte revérifié pour TOUTES les routes d'hôte
  r.use(fileRoutes(ctx));
  r.use(gitRoutes(ctx));
  r.use(monitorRoutes(ctx));
  r.use(serviceRoutes(ctx));
  r.use(claudeRoutes(ctx));
  r.use(systemRoutes(ctx));
  r.use(terminalRoutes(ctx));
  r.use(agentRoutes(ctx));
  ctx.rewind = new Rewind(ctx);
  ctx.behavior = new Behavior(ctx);
  ctx.agents.behavior = ctx.behavior;
  r.use(rewindRoutes(ctx));
  r.use(previewRoutes(ctx));
  r.use(xrayRoutes(ctx));
  r.use(behaviorRoutes(ctx));
  r.use(productivityRoutes(ctx));
  r.use(hostAdminRoutes(ctx));
  r.use(compareRoutes(ctx));
  r.use(copyRoutes(ctx));
  // Playbooks : exécutions (désactivées par défaut, voir `automation.enabled`) puis routes.
  ctx.automationRuns = new RunManager({ automation: ctx.automation, db: ctx.db, hosts: ctx.hosts, pool: ctx.pool, agents: ctx.agents, journal: ctx.journal, alerts: ctx.alerts });
  ctx.automationRuns.recover();
  ctx.automationScheduler = new Scheduler({ automation: ctx.automation, runs: ctx.automationRuns, db: ctx.db, journal: ctx.journal });
  ctx.automationTriggers = new Triggers({ automation: ctx.automation, runs: ctx.automationRuns, db: ctx.db, vault: ctx.vault, journal: ctx.journal, alerts: ctx.alerts });
  ctx.alerts.onRaised = (a) => { ctx.automationTriggers.onAlert(a).catch(() => {}); };
  r.use(automationRoutes(ctx));
  ctx.posture = new PostureService({ db: ctx.db, hosts: ctx.hosts, pool: ctx.pool, journal: ctx.journal, version: ctx.version });
  r.use(postureRoutes(ctx));
  ctx.updates = new UpdateService({ db: ctx.db, hosts: ctx.hosts, pool: ctx.pool, journal: ctx.journal });
  ctx.updates.recover();
  r.use(updateRoutes(ctx));
  ctx.fixes = new FixService({ automation: ctx.automation, runs: ctx.automationRuns, hosts: ctx.hosts, pool: ctx.pool, journal: ctx.journal, posture: ctx.posture });
  r.use(fixRoutes(ctx));
  return r;
}

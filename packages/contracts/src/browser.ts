// Product-owned public browser API. Apache-2.0; no persistence or server imports.
import { z } from 'zod';
import { securityFusionContainmentPreviewSchema, securityFusionInvestigationDraftSchema } from './index.js';
import { labStatusSchema,labRunSchema,labComparisonSchema,labTransitionSchema,labDecisionSchema } from './lab.js';
const id=z.string().min(1),text=z.string(),time=z.string(),json=z.record(z.string(),z.json());
const severity=z.enum(['info','low','medium','high','critical']);
export const fusionCaseSchema=z.object({id,title:text,severity,status:text,confidence:z.number(),summary:text,firstSeenAt:time,lastSeenAt:time,recommendedInvestigation:z.array(text),evidenceSteps:z.array(text)});
export const fusionEventSchema=z.object({id,eventId:text,source:text,kind:text,observedAt:time,severity,confidence:z.number(),summary:text,integritySha256:text,confidenceContribution:z.number().optional(),attributes:json.optional()});
export const fusionEntitySchema=z.object({id,type:text,canonical:text,label:text,lastSeenAt:time});
export const fusionSourceSchema=z.object({source:text,status:text,lastEventAt:time.nullish(),lastSuccessAt:time.nullish(),lastError:text.nullish(),checkpoint:text.nullish(),lastErrorAt:time.nullish(),lastPollAt:time.nullish(),lastPollRecords:z.number().int().nullish(),lastPollPages:z.number().int().nullish()});
export const fusionCollectorSchema=z.object({id,displayName:text,allowedSources:z.array(text),schemaVersion:text,dataClassification:text,status:text,cursorHealth:text,lastReceiptAt:time.nullish(),lastSuccessAt:time.nullish(),revokedAt:time.nullish()});
export const fusionEvidenceSchema=z.object({id,sourceLocator:text.optional(),sha256:text,preservedAt:time,mediaType:text});
const investigation=z.object({id,revision:z.number().int(),draft:securityFusionInvestigationDraftSchema,authorId:text,createdAt:time});
const action=z.object({id,kind:text,status:text,createdAt:time,previewSha256:text.optional()});
export const fusionCaseDetailSchema=z.object({case:fusionCaseSchema,events:z.array(fusionEventSchema),entities:z.array(fusionEntitySchema),evidence:z.array(fusionEvidenceSchema),investigations:z.array(investigation),actions:z.array(action),labRunId:text.nullable(),responseAvailable:z.boolean(),canApprove:z.boolean(),approvalMode:z.enum(['console','external'])});
/**
 * Magnus inventory sync state. status: unconfigured, paused (writes paused or rehearsal),
 * pending (no sync finished since start), healthy, degraded (Magnus skipped some nodes)
 * or error (the sync failed, or Magnus skipped every node). message reads like
 * "degraded: 2 nodes skipped (agent_tls_required: 2)"; null when healthy.
 */
export const fusionInventoryStatusSchema=z.object({status:text,message:text.nullable(),lastAttemptAt:time.nullable(),lastSuccessAt:time.nullable(),lastError:text.nullable(),targetCount:z.number().int().nullable(),skippedCount:z.number().int(),skippedByReason:z.record(z.string(),z.number().int())});
/** Skipped nodes stay ineligible for new containment actions; release still works. known: Cindertrace has a target record for it. */
export const fusionInventorySchema=fusionInventoryStatusSchema.extend({skipped:z.array(z.object({id,name:text,reason:text,known:z.boolean()}))});
export const fusionOverviewSchema=z.object({generatedAt:time,openCases:z.array(fusionCaseSchema),sources:z.array(fusionSourceSchema),bySeverity:z.array(z.object({severity:text,_count:z.object({id:z.number().int()})})),inventory:fusionInventoryStatusSchema.optional()});
export const fusionPoliciesSchema=z.object({eventRetentionDays:z.number(),preservedEvidenceDays:z.number(),caseArchiveDays:z.number(),archiveGraceDays:z.number(),deletionReceiptDays:z.number(),perCaseCeilings:z.object({events:z.number(),entities:z.number(),relationships:z.number(),preservedEvidence:z.number(),preservedEvidenceBytes:z.number()}),approvalTtlMinutes:z.number(),allowedActions:z.array(text),deniedActions:z.array(text),isolation:z.object({defaultMinutes:z.number(),maximumMinutes:z.number(),defaultPolicy:text})});
export const fusionAuditSchema=z.object({verification:z.object({state:text,legacyEntries:z.number(),totalEntries:z.number()}),events:z.array(z.object({id,timestamp:time,action:text,actorId:text,targetId:text,verificationState:text})),total:z.number()});
export const securityAdminDecisionSchema=z.object({planSha256:z.string().regex(/^[a-f0-9]{64}$/),previewSha256:z.string().regex(/^[a-f0-9]{64}$/),confirmed:z.literal(true)}).strict();
const actionView=z.object({id,status:text,previewSha256:text.optional(),preview:json.optional(),plan:json.optional(),approvalExpiresAt:time.optional(),caseId:text.optional(),commandId:text.nullish()});
const decision=z.object({id,actionId:id,executionId:text.nullable()}).loose();
export const securityBrowserContractVersion=1;
export const securityBrowserRoutes:{method:string;path:string;response:z.ZodType;request?:z.ZodType}[]=[
 {method:'GET',path:'/overview',response:fusionOverviewSchema},
 {method:'GET',path:'/cases',response:z.array(fusionCaseSchema)},
 {method:'GET',path:'/cases/{id}',response:fusionCaseDetailSchema},
 {method:'GET',path:'/events',response:z.array(fusionEventSchema)},
 {method:'GET',path:'/entities',response:z.array(fusionEntitySchema)},
 {method:'GET',path:'/sources',response:z.array(fusionSourceSchema)},
 {method:'GET',path:'/inventory',response:fusionInventorySchema},
 {method:'GET',path:'/source-registry',response:z.array(fusionCollectorSchema)},
 {method:'GET',path:'/evidence',response:z.array(fusionEvidenceSchema)},
 {method:'GET',path:'/policies',response:fusionPoliciesSchema},
 {method:'GET',path:'/audit',response:fusionAuditSchema},
 {method:'POST',path:'/cases/{id}/investigations',request:securityFusionInvestigationDraftSchema,response:investigation},
 {method:'POST',path:'/cases/{id}/evidence/{eventId}/preserve',response:fusionEvidenceSchema},
 {method:'POST',path:'/cases/{id}/actions/preview',request:securityFusionContainmentPreviewSchema,response:actionView},
 {method:'GET',path:'/approval-plans/{id}',response:json},
 ...['request','cancel','release'].map(suffix=>({method:'POST',path:'/actions/{id}/'+suffix,response:actionView})),
 ...['approve','reject'].map(suffix=>({method:'POST',path:'/actions/{id}/'+suffix,request:securityAdminDecisionSchema,response:decision})),
 {method:'GET',path:'/lab',response:labStatusSchema},
 {method:'GET',path:'/lab/runs/{id}',response:labRunSchema},
 {method:'GET',path:'/lab/runs/{id}/comparison',response:labComparisonSchema},
 {method:'POST',path:'/lab/runs',request:z.object({}).strict(),response:z.object({id,caseId:id})},
 {method:'POST',path:'/lab/runs/{id}/restart',request:z.object({}).strict(),response:z.object({id,caseId:id})},
 ...['advance','complete'].map(suffix=>({method:'POST',path:'/lab/runs/{id}/'+suffix,request:labTransitionSchema,response:z.object({id,stage:z.number().int(),status:text})})),
 {method:'POST',path:'/lab/runs/{id}/simulations/{simulationId}/decision',request:labDecisionSchema,response:z.object({id,status:text,simulated:z.literal(true)})},
];
/** HiveEvent v1 feed served at /api/v1/hive/events (outside the /api/v1/security-fusion routes). */
export const CINDERTRACE_HIVE_EVENT_TYPES=['case.opened','case.reopened','case.severity.raised','case.closed','containment.approval.requested','containment.approval.approved','containment.approval.rejected','containment.action.succeeded','containment.action.failed','containment.action.unknown','containment.release.requested','containment.action.released'] as const;
const hiveIdentifier=z.string().regex(/^[a-z0-9_-]{2,32}$/u);
export const hiveEventSchema=z.object({
 id:z.string().min(1).max(128).regex(/^cindertrace:[A-Za-z0-9._:-]+$/u),
 product:z.literal('cindertrace'),
 type:z.enum(CINDERTRACE_HIVE_EVENT_TYPES),
 severity:z.enum(['info','warning','critical']),
 title:z.string().min(1).max(200),
 summary:z.string().max(2000),
 occurredAt:z.iso.datetime({precision:3}),
 subject:z.object({actorId:hiveIdentifier.optional(),agentRef:z.string().regex(/^[a-z0-9_-]{2,32}~[a-z0-9_-]{2,32}$/u).optional(),nodeId:hiveIdentifier.optional()}).strict().optional(),
 link:z.object({product:z.literal('cindertrace'),path:z.string().regex(/^\/security-fusion\/cases\/[^/?#\\]+$/u).max(1024)}).strict(),
 sourceRef:z.string().min(1).max(256).optional(),
}).strict();
export const hiveEventPageSchema=z.object({data:z.array(hiveEventSchema),nextCursor:z.string().nullable()}).strict();
export const hiveEventsFeedRoute={method:'GET',path:'/api/v1/hive/events',query:z.object({after:z.string().regex(/^[A-Za-z0-9._~:-]{1,512}$/u).optional(),limit:z.coerce.number().int().min(1).max(200).optional()}),response:hiveEventPageSchema} as const;
export type HiveEventRecord=z.infer<typeof hiveEventSchema>;
export function securityBrowserRoute(path:string,method='GET') {
 if(!path.startsWith('security-fusion/') || /[\\#]/u.test(path) || path.includes('..'))throw Error('Invalid security browser path');
 const pathname='/'+path.slice('security-fusion/'.length).split('?')[0];
 const route=securityBrowserRoutes.find(value=>value.method===method.toUpperCase()&&new RegExp('^'+value.path.replace(/\{[^}]+\}/gu,'[^/]+')+'$','u').test(pathname));
 if(!route)throw Error('Security browser route has no released contract');return route;
}
/**
 * List routes served a page at a time: pass `?cursor=<nextCursor>`; nextCursor is null on the
 * last page. It is optional here so a client can still read an API from before paging.
 */
export const securityBrowserPagedRoutes=['/cases','/events','/entities','/evidence'];
export function securityBrowserResponseSchema(path:string,method='GET') {
 const route=securityBrowserRoute(path,method);
 return z.object({success:z.literal(true),data:route.response,...(method==='GET'&&securityBrowserPagedRoutes.includes(route.path)?{nextCursor:z.string().nullable().optional()}:{})});
}
export type FusionCase=z.infer<typeof fusionCaseSchema>;
export type FusionEvent=z.infer<typeof fusionEventSchema>;
export type FusionEntity=z.infer<typeof fusionEntitySchema>;
export type FusionSource=z.infer<typeof fusionSourceSchema>;
export type FusionCollector=z.infer<typeof fusionCollectorSchema>;
export type FusionInventoryStatus=z.infer<typeof fusionInventoryStatusSchema>;
export type FusionInventory=z.infer<typeof fusionInventorySchema>;

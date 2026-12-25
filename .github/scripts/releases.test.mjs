import test from 'node:test'
import assert from 'node:assert/strict'
import { chooseRelease, resolveReleases } from './releases.mjs'

const cfg = { repo:'boveus/aliens', branch:'master', workflow:'pages.yml' }
const previous = { sha:'1'.repeat(40), run:1 }
const next = { sha:'2'.repeat(40), run:2 }
const response = (changes = {}) => ({ total_count:1, workflow_runs:[{
  repository:{full_name:cfg.repo}, head_repository:{full_name:cfg.repo}, head_branch:cfg.branch,
  event:'workflow_dispatch', path:'.github/workflows/pages.yml', status:'completed',
  conclusion:'success', head_sha:next.sha, run_number:next.run, ...changes,
}]})
const plan = (deployed, history) => resolveReleases(async (url) => {
  if (url.startsWith('https://brandonsstewart.com/')) {
    return deployed ? Response.json({aliens:deployed}) : new Response('', {status:404})
  }
  const {pathname, searchParams} = new URL(url)
  assert.equal(pathname, '/repos/boveus/aliens/actions/workflows/pages.yml/runs')
  assert.equal(searchParams.get('branch'), 'master')
  assert.equal(searchParams.get('event'), 'workflow_dispatch')
  assert.equal(searchParams.get('status'), 'success')
  return Response.json(history)
})

test('bootstrap and subsequent publish select exactly the successful commit', async () => {
  for (const deployed of [undefined, previous]) {
    assert.deepEqual(await plan(deployed,response()),{changed:true,releases:{aliens:next}})
  }
  assert.equal((await plan(next,response())).changed,false)
})
test('expired or older runs never regress an existing release', async () => {
  const empty = {total_count:0,workflow_runs:[]}
  assert.equal((await plan(next,empty)).changed,false)
  assert.deepEqual(chooseRelease(cfg,next,response({run_number:1,head_sha:previous.sha})),next)
  await assert.rejects(plan(undefined,empty))
})
test('invalid run, ref or origin cannot choose a commit', () => {
  for (const changes of [{event:'push'},{conclusion:'failure'},{status:'in_progress'},
    {head_branch:'work'},{head_repository:{full_name:'another/aliens'}},
    {head_sha:'master'},{path:'.github/workflows/test.yml'},{run_number:0}]) {
    assert.throws(()=>chooseRelease(cfg,previous,response(changes)))
  }
})
test('an unreachable API or domain cannot trigger a partial deployment', async () => {
  await assert.rejects(resolveReleases(async()=>new Response('',{status:502})))
  await assert.rejects(resolveReleases(async url=>url.startsWith('https://api.github.com/')
    ? new Response('',{status:403}) : Response.json({aliens:previous})))
})

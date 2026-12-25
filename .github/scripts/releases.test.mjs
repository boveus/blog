import test from 'node:test'
import assert from 'node:assert/strict'
import { chooseRelease, resolveReleases } from './releases.mjs'

const cfg = { repo:'boveus/aliens', branch:'master', workflow:'pages.yml' }
const previous = { sha:'1'.repeat(40), run:1 }
const next = { sha:'2'.repeat(40), run:2 }
const artbot = { sha:'a'.repeat(40), run:7 }
const both = { aliens:next, artbot }
const empty = { total_count:0, workflow_runs:[] }
const response = (changes = {}, repo = cfg.repo, release = next) => ({ total_count:1, workflow_runs:[{
  repository:{full_name:repo, private:false}, head_repository:{full_name:repo, private:false}, head_branch:cfg.branch,
  event:'workflow_dispatch', path:'.github/workflows/pages.yml', status:'completed',
  conclusion:'success', head_sha:release.sha, run_number:release.run, ...changes,
}]})
const artRun = (changes) => response(changes, 'boveus/artbot', artbot)
const plan = (deployed, aliens = response(), art = artRun()) => resolveReleases(async (url) => {
  if (url === 'https://brandonsstewart.com/site-releases.json') {
    return deployed ? Response.json(deployed) : new Response('', {status:404})
  }
  const {origin, pathname, searchParams} = new URL(url)
  assert.equal(origin, 'https://api.github.com')
  const match = pathname.match(/^\/repos\/boveus\/(aliens|artbot)\/actions\/workflows\/pages\.yml\/runs$/)
  assert.ok(match)
  assert.equal(searchParams.get('branch'), 'master')
  assert.equal(searchParams.get('event'), 'workflow_dispatch')
  assert.equal(searchParams.get('status'), 'success')
  assert.equal(searchParams.get('per_page'), '1')
  const history = match[1] === 'aliens' ? aliens : art
  return history instanceof Response ? history : Response.json(history)
})

test('bootstrap and subsequent publish select exactly the successful commit', async () => {
  assert.deepEqual(await plan(),{changed:true,releases:both})
  assert.deepEqual(await plan(both),{changed:false,releases:both})
})
test('only the two GitHub API lookups receive the job token', async () => {
  const calls = []
  const result = await resolveReleases(async (url, options) => {
    const {origin, pathname} = new URL(url)
    const auth = new Headers(options.headers).get('Authorization')
    calls.push([origin,auth])
    if (origin === 'https://brandonsstewart.com') return Response.json(both)
    assert.equal(options.redirect,'error')
    return Response.json(pathname.includes('/artbot/') ? artRun() : response())
  },'test-only')
  assert.deepEqual(calls,[
    ['https://brandonsstewart.com',null],
    ['https://api.github.com','Bearer test-only'],
    ['https://api.github.com','Bearer test-only'],
  ])
  assert.deepEqual(result,{changed:false,releases:both})
})
test('an Aliens-only deployment adds Artbot even if the Aliens run has expired', async () => {
  for (const history of [response(), empty]) {
    assert.deepEqual(await plan({aliens:next},history),{changed:true,releases:both})
  }
})
test('either app can advance without changing the other release', async () => {
  const earlier = { sha:'9'.repeat(40), run:6 }
  assert.deepEqual(await plan({aliens:previous,artbot}),{changed:true,releases:both})
  assert.deepEqual(await plan({aliens:next,artbot:earlier}),{changed:true,releases:both})
})
test('a missing or invalid Artbot run blocks the first combined deployment', async () => {
  await assert.rejects(plan({aliens:previous},response(),{}), /Missing workflow history/)
  for (const art of [empty, response(), artRun({head_sha:'master'}), artRun({event:'push'})]) {
    await assert.rejects(plan({aliens:previous},response(),art), /boveus\/artbot/)
  }
})
test('expired or older runs never regress an existing release', async () => {
  assert.deepEqual(await plan(both,empty,empty),{changed:false,releases:both})
  assert.deepEqual(chooseRelease(cfg,next,response({run_number:1,head_sha:previous.sha})),next)
  await assert.rejects(plan(undefined,empty))
})
test('invalid run, ref or origin cannot choose a commit', () => {
  for (const changes of [{event:'push'},{conclusion:'failure'},{status:'in_progress'},
    {head_branch:'work'},{head_repository:{full_name:'another/aliens', private:false}},
    {repository:{full_name:cfg.repo,private:true}},{head_repository:{full_name:cfg.repo,private:true}},
    {head_sha:'master'},{path:'.github/workflows/test.yml'},{run_number:0}]) {
    assert.throws(()=>chooseRelease(cfg,previous,response(changes)))
  }
})
test('an unreachable API or domain cannot trigger a partial deployment', async () => {
  await assert.rejects(resolveReleases(async()=>new Response('',{status:502})))
  const denied = new Response('',{status:403})
  await assert.rejects(plan(both,denied), /Release check failed for aliens: 403/)
  await assert.rejects(plan(both,response(),denied), /Release check failed for artbot: 403/)
})

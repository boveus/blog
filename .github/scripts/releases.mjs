import { appendFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

// Only explicitly configured public projects can join the domain deployment.
// Each entry needs a matching checkout, build and path check in deploy.yml.
const projects = {
  aliens: { repo: 'boveus/aliens', branch: 'master', workflow: 'pages.yml' },
  artbot: { repo: 'boveus/artbot', branch: 'master', workflow: 'pages.yml' },
}

const sha = /^[a-f0-9]{40}$/
function validRelease(value) {
  return typeof value?.sha === 'string' && sha.test(value.sha) &&
    Number.isSafeInteger(value.run) && value.run > 0
}

export function chooseRelease(config, previous, response) {
  const { repo, branch, workflow } = config
  if (previous !== undefined && !validRelease(previous)) throw Error('Invalid published release')
  if (!Array.isArray(response?.workflow_runs)) throw Error('Missing workflow history')
  const run = response.workflow_runs[0]
  // GitHub can age old runs out of its history. Keep the deployed version.
  if (!run && response.total_count === 0 && previous) return previous
  if (run?.repository?.full_name !== repo || run.head_repository?.full_name !== repo ||
      run.repository.private !== false || run.head_repository.private !== false ||
      run.head_branch !== branch || run.event !== 'workflow_dispatch' ||
      run.path !== '.github/workflows/' + workflow ||
      run.status !== 'completed' || run.conclusion !== 'success') {
    throw Error('No verified manual release for ' + repo)
  }
  const next = { run: run.run_number, sha: run.head_sha }
  if (!validRelease(next)) throw Error('Invalid release metadata for ' + repo)
  if (previous && previous.run > next.run) return previous
  if (previous?.run === next.run && previous.sha !== next.sha) throw Error('Release SHA mismatch')
  return next
}

export async function resolveReleases(request = fetch, githubToken) {
  const deployed = await request('https://brandonsstewart.com/site-releases.json', { cache: 'no-store' })
  if (!deployed.ok && deployed.status !== 404) throw Error('Domain check failed: ' + deployed.status)
  const current = deployed.ok ? await deployed.json() : {}
  // Use the job's read-only identity for public GitHub API requests on shared runners.
  const headers = {Accept:'application/vnd.github+json'}
  if (githubToken) headers.Authorization = 'Bearer ' + githubToken
  const releases = {}
  let changed = false
  for (const [name, config] of Object.entries(projects)) {
    const { repo, branch, workflow } = config
    const query = new URLSearchParams({branch, event:'workflow_dispatch', status:'success', per_page:'1'})
    const url = `https://api.github.com/repos/${repo}/actions/workflows/${workflow}/runs?${query}`
    const response = await request(url, {headers, redirect:'error'})
    if (!response.ok) throw Error('Release check failed for ' + name + ': ' + response.status)
    const release = chooseRelease(config, current[name], await response.json())
    releases[name] = release
    if (release.run !== current[name]?.run) changed = true
  }
  return { changed, releases }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { changed, releases } = await resolveReleases(fetch, process.env.GITHUB_TOKEN)
  const result = 'changed=' + changed + '\nreleases=' + JSON.stringify(releases) + '\n'
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, result)
  console.log(result)
}

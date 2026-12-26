import { useLayoutEffect } from 'react'
import { Routes, Route, Link, Navigate, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import Library from './pages/Library.jsx'
import Arrow from './components/Arrow.jsx'
import './App.css'

const sections = [
  { path: '/', name: 'Home' },
  { path: '/photography', name: 'Photography' },
  { path: '/projects', name: 'Side projects' },
]

function App() {
  const { pathname, key } = useLocation()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const collection = params.get('collection')
  const current = collection ? '/photography' : pathname

  // HashRouter owns the URL fragment. Scroll to the named section on home
  // navigation, but keep focus and position when changing gallery filters.
  const homeKey = collection ? null : key
  useLayoutEffect(() => {
    const section = pathname !== '/' && document.getElementById(pathname.slice(1))
    if (section) {
      section.focus({ preventScroll: true })
      section.scrollIntoView()
    } else {
      if (collection) document.getElementById('main-content').focus({ preventScroll: true })
      window.scrollTo(0, 0)
    }
  }, [pathname, collection, homeKey])

  function backToTop() {
    if (!collection && pathname !== '/') navigate('/')
    document.getElementById('home-link').focus({ preventScroll: true })
    window.scrollTo(0, 0)
  }

  return (
    <div className="site">
      <button className="skip-link" onClick={() => document.getElementById('main-content').focus()}>Skip to content</button>
      <header className="site-header">
        <Link className="site-name" id="home-link" to="/">
          <img src="/compass.svg" width="34" height="34" alt="" />
          Brandon Stewart
        </Link>
        <nav className="site-nav" aria-label="Main">
          {sections.map(({ path, name }) => (
            <Link key={path} to={path} aria-current={current === path ? 'location' : undefined}>
              {name}
            </Link>
          ))}
        </nav>
      </header>

      <main id="main-content" tabIndex={-1}>
        <Routes>
          {sections.map(({ path }) => <Route key={path} path={path} element={<Library />} />)}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>

      <footer className="site-footer">
        <span>© {new Date().getFullYear()} Brandon Stewart</span>
        <button type="button" onClick={backToTop}>Back to top <Arrow direction="up" /></button>
      </footer>
    </div>
  )
}

export default App

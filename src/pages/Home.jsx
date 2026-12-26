import Arrow from '../components/Arrow.jsx'
import projects from '../projects.js'

function Intro() {
  return (
    <section className="intro" aria-labelledby="intro-title">
      <div>
        <h1 id="intro-title">Hi, I’m Brandon<span>.</span></h1>
        <p>I’m a software and product security engineer. <br />For fun, I take photos and build side projects.</p>
        <div className="social-links">
          <a href="https://github.com/boveus">
            <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
              <path d="M12 .5a11.8 11.8 0 0 0-3.73 23c.59.11.8-.26.8-.57v-2.2c-3.29.71-3.98-1.39-3.98-1.39-.54-1.38-1.31-1.75-1.31-1.75-1.08-.73.08-.72.08-.72 1.19.08 1.82 1.22 1.82 1.22 1.06 1.81 2.77 1.29 3.45.98.11-.77.41-1.29.75-1.59-2.63-.29-5.39-1.31-5.39-5.84 0-1.29.46-2.35 1.22-3.18-.12-.3-.53-1.5.12-3.13 0 0 1-.32 3.26 1.21a11.32 11.32 0 0 1 5.93 0c2.26-1.53 3.25-1.21 3.25-1.21.65 1.63.24 2.83.12 3.13.76.83 1.22 1.89 1.22 3.18 0 4.54-2.77 5.54-5.4 5.84.43.37.8 1.09.8 2.2v3.25c0 .32.22.69.82.57A11.8 11.8 0 0 0 12 .5Z"/>
            </svg>
            GitHub
          </a>
          <a href="https://www.linkedin.com/in/brandon-scott-stewart/">
            <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
              <path fillRule="evenodd" d="M3 1h18a2 2 0 0 1 2 2v18a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V3a2 2 0 0 1 2-2Zm1.3 8h3.2v10.5H4.3Zm1.6-5.1a1.9 1.9 0 1 0 0 3.8 1.9 1.9 0 0 0 0-3.8ZM10 9h3.1v1.45c.6-1.07 1.7-1.73 3.23-1.73 3.45 0 4.03 2.27 4.03 5.21v5.57h-3.25v-5c0-1.2-.02-2.85-1.77-2.85-1.79 0-2.07 1.35-2.07 2.77v5.08H10Z"/>
            </svg>
            LinkedIn
          </a>
          <a href="mailto:me@brandonsstewart.com">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" aria-hidden="true">
              <rect x="1.5" y="4" width="21" height="16" rx="3" />
              <path d="m2 6 10 7 10-7" />
            </svg>
            Email
          </a>
        </div>
      </div>
      <img className="intro-art" src="/images/mountains.webp" width="1400" height="550" alt="" />
    </section>
  )
}

function Projects() {
  return (
    <section id="projects" className="home-section" tabIndex={-1} aria-labelledby="projects-title">
      <h2 className="section-title" id="projects-title">
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path d="m6 7-5 5 5 5m12-10 5 5-5 5M14.5 4l-5 16" />
        </svg>
        Side projects
      </h2>
      <div className="project-list">
        {projects.map(({ title, description, url, image, theme }) => (
          <a className="project" data-theme={theme} href={url} key={url}>
            {image && <img src={image} alt="" className="project-art" />}
            <div className="project-copy">
              <h3>{title}</h3>
              <p>{description}</p>
              <span className="project-action">Open project <Arrow direction="diagonal" /></span>
            </div>
          </a>
        ))}
      </div>
    </section>
  )
}

export default function Home({ children }) {
  return (
    <>
      <Intro />
      <section className="home-section" id="photography" tabIndex={-1} aria-labelledby="photography-title">
        <h2 className="section-title" id="photography-title">
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M4 6.5h3L9 3.5h6l2 3h3a2.5 2.5 0 0 1 2.5 2.5v9a2.5 2.5 0 0 1-2.5 2.5H4A2.5 2.5 0 0 1 1.5 18V9A2.5 2.5 0 0 1 4 6.5Z" />
            <circle cx="12" cy="13" r="4" />
          </svg>
          Photography
        </h2>
        {children}
      </section>
      <Projects />
    </>
  )
}

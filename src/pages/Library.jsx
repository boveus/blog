import { useState, useCallback, useEffect } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import Home from './Home.jsx'
import Arrow from '../components/Arrow.jsx'
import Lightbox from '../components/Lightbox.jsx'
import FilterBar from '../components/FilterBar.jsx'
import useGallery from '../hooks/useGallery.js'
import './Gallery.css'

const base = import.meta.env.BASE_URL
const pageSize = 36
const details = {
  macro: {
    text: 'Insects, fungi, plants, and other close-up subjects.',
    cover: 'photos/macro/bugs/bees/bee.webp',
  },
  peru: {
    text: 'Photos from my trip to Peru, organized by location and part of the route.',
    cover: 'photos/peru/macchu-picchu/img_8004.webp',
  },
  georgia: {
    text: 'Photos taken in Georgia.',
    cover: 'photos/georgia/img_8656.webp',
  },
  hull: {
    text: 'A December walk along the docks and pebble beaches of Hull, Massachusetts.',
    cover: 'photos/hull/img_9112.webp',
  },
}

function Collections({ collections }) {
  return (
    <div className="collection-grid">
      {collections.map(({ name, slug, allPhotos }) => {
        const cover = allPhotos.find(photo => photo.src === details[slug]?.cover) || allPhotos[0]
        return (
          <Link className="collection-card" key={slug} to={`/?collection=${slug}`}>
            <img src={base + (cover.thumbnail || cover.src)} alt="" loading="lazy" />
            <div className="collection-caption">
              <div>
                <h3>{name}</h3>
                <p>{allPhotos.length} {allPhotos.length === 1 ? 'photo' : 'photos'}</p>
              </div>
              <Arrow />
            </div>
          </Link>
        )
      })}
    </div>
  )
}

function Gallery({ gallery, category, query }) {
  const { selected, collections, filteredPhotos, categories } = gallery
  const { slug, name } = selected
  const [params, setParams] = useSearchParams()
  const [lightboxIndex, setLightboxIndex] = useState(null)
  const [limit, setLimit] = useState(pageSize)
  const close = useCallback(() => setLightboxIndex(null), [])
  const next = useCallback(() => setLightboxIndex(i => (i + 1) % filteredPhotos.length), [filteredPhotos.length])
  const prev = useCallback(() => setLightboxIndex(i => (i - 1 + filteredPhotos.length) % filteredPhotos.length), [filteredPhotos.length])

  useEffect(() => {
    const previous = document.title
    document.title = `${name} Photography — Brandon Stewart`
    return () => { document.title = previous }
  }, [name])

  function filter(key, value) {
    const updated = new URLSearchParams(params)
    if (!value || (key === 'category' && value === 'All')) updated.delete(key)
    else updated.set(key, value)
    setParams(updated, { replace: key === 'q' })
    setLimit(pageSize)
    close()
  }

  return (
    <div className="gallery">
      <Link className="back-link" to="/photography"><Arrow direction="left" /> All collections</Link>
      <header className="collection-heading">
        <h1>{name}</h1>
        <p>{details[slug]?.text}</p>
      </header>
      <section aria-label={`${name} photographs`}>
        <FilterBar
          categories={categories}
          activeCategory={category}
          onCategoryChange={v => filter('category', v)}
          searchQuery={query}
          onSearchChange={v => filter('q', v)}
          resultCount={filteredPhotos.length}
        >
          <nav className="collection-switch" aria-label="Switch collection">
            {collections.map(c => (
              <Link aria-current={c.slug === slug ? 'page' : undefined} key={c.slug} to={`/?collection=${c.slug}`}>
                {c.name} <span>{c.allPhotos.length}</span>
              </Link>
            ))}
          </nav>
        </FilterBar>
        {filteredPhotos.length > 0 ? (
          <div className={`photo-grid photo-grid--${slug}`}>
            {filteredPhotos.slice(0, limit).map((photo, index) => (
              <button
                key={photo.src}
                style={{ '--photo-ratio': photo.width && photo.height ? photo.width / photo.height : 1.5 }}
                className="photo-card"
                onClick={() => setLightboxIndex(index)}
                type="button"
                aria-label={`View ${photo.caption || photo.alt}`}
              >
                <img src={base + (photo.thumbnail || photo.src)} alt={photo.alt || photo.caption || ''}
                  width={photo.width} height={photo.height} loading="lazy" decoding="async" />
                <span className="photo-info">
                  <span className="photo-caption">{photo.caption}</span>
                  {photo.species && <span className="photo-species">{photo.species}</span>}
                  {categories.length > 2 && !photo.caption?.startsWith(photo.category) && (
                    <span className="photo-category-label">{photo.category}</span>
                  )}
                </span>
              </button>
            ))}
          </div>
        ) : (
          <div className="gallery-empty">
            <p>No photos match your search.</p>
            <button onClick={() => { setParams({ collection: slug }); setLimit(pageSize) }}>Clear filters</button>
          </div>
        )}
        {filteredPhotos.length > limit && (
          <div className="load-more">
            <p>Showing {limit} of {filteredPhotos.length} photos</p>
            <button onClick={() => setLimit(n => n + pageSize)}>Show more photos <Arrow direction="down" /></button>
          </div>
        )}
      </section>
      {lightboxIndex !== null && filteredPhotos[lightboxIndex] && (
        <Lightbox photos={filteredPhotos} currentIndex={lightboxIndex} onClose={close} onNext={next} onPrev={prev} />
      )}
    </div>
  )
}

export default function Library() {
  const [params] = useSearchParams()
  const collection = params.get('collection') || ''
  const category = params.get('category') || 'All'
  const query = params.get('q') || ''
  const gallery = useGallery(query, category, collection)
  const { collections, selected, isLoading, error } = gallery

  if (selected) return <Gallery key={selected.slug} gallery={gallery} category={category} query={query} />

  let content = <Collections collections={collections} />
  if (isLoading) content = collection ? (
    <div className="loading-state" role="status">Opening the photo library…</div>
  ) : (
    <div className="collection-grid" aria-busy="true" role="status" aria-label="Loading photography collections">
      {Object.keys(details).map(slug => <div className="collection-card" key={slug} />)}
    </div>
  )
  if (error) content = (
    <div className="gallery-empty" role="alert">
      <p>The photo library couldn’t load. Please check your connection.</p>
      <button onClick={() => window.location.reload()}>Try again</button>
    </div>
  )

  if (collection && (isLoading || error)) return content
  return <Home>{content}</Home>
}

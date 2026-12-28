import { access, mkdir, readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import sharp from 'sharp'

// Run from the repository root with the path to the retouched JPEGs.
if (!process.argv[2]) throw new Error('Usage: node scripts/import-hull.mjs "/path/to/Hull Selects"')
const source = path.resolve(process.argv[2])
const library = JSON.parse(await readFile('public/library.json', 'utf8'))
const selections = [
  [9112, 'Buoys on the Dock', 'Red and green channel buoys line a wooden dock across the water from a white boathouse.'],
  [9045, 'The Boat Ramp', 'A rocky seawall curves toward a boat ramp and gray buildings on pilings.'],
  [8980, 'Across the Harbor', 'A long pier reaches out from a wooded shore dotted with small brick buildings.'],
  [9025, 'Old Pilings', 'A line of weathered pilings leads toward a fishing boat beyond the pebble beach.'],
  [9093, 'At the End of the Pier', 'Figures stand beneath a hoist at the end of a pier as sunlight filters through the clouds.'],
  [9116, 'Number 35', 'Rusty chains trail from an orange and white buoy marked 35 on cracked pavement.'],
  [9063, 'Lobster Trap Tree', 'A star tops a Christmas tree made of stacked lobster traps, with a wooden gate at its base.'],
  [9081, 'Looking Up Through the Traps', 'From inside the tree, rows of wire traps form concentric rings around a yellow hub.'],
  [9083, 'Hanging Floats', 'Striped fishing floats hang inside the lobster trap tree, backlit by daylight through the wire mesh.'],
  [9130, 'Houses on the Pond', 'Hillside houses reflect in still water beyond a low wooden fence and an empty bench.'],
  [9181, 'Along the Beach', 'A gull glides above a curving stretch of pebbles where two lines of surf meet the shore.'],
  [9191, 'Water’s Edge', 'A thin scallop of white foam spreads over wet sand and dark pebbles.'],
  [9219, 'Green Breaker', 'A green wave breaks parallel to the horizon beyond a scattering of stones on wet sand.'],
  [9251, 'Liftoff', 'A gull raises its wings just above the top of a wooden utility pole.'],
  [9253, 'Above the Wire', 'A gull glides with wings outstretched above a single diagonal wire in a gray sky.'],
  [9159, 'Behind the Dunes', 'The low sun shines through bands of cloud above beach grass and the dark roofs of houses.'],
  [9289, 'Last Light', 'A narrow strip of sunlight on the water silhouettes a fire hydrant and two figures beneath dark clouds.'],
]

const collection = { name: 'Hull, MA', slug: 'hull', categories: [], photos: [] }
const previous = library.categories.find(c => c.slug === collection.slug)
const input = id => path.join(source, `IMG_${id}.JPG`)
await Promise.all(selections.map(([id]) => access(input(id))))
for (const folder of ['photos/hull', 'thumbnails/photos/hull']) {
  await mkdir(path.join('public', folder), { recursive: true })
}
for (const [id, caption, description] of selections) {
  const src = `photos/hull/img_${id}.webp`
  const thumbnail = `thumbnails/${src}`
  const exportPhoto = (target, size, quality) => sharp(input(id), { autoOrient: true })
    .resize({ width: size, height: size, fit: 'inside', withoutEnlargement: true })
    .webp({ quality })
    .toFile(path.join('public', target))
  const { width, height } = await exportPhoto(src, 2400, 84)
  await exportPhoto(thumbnail, 800, 78)
  collection.photos.push({
    caption, alt: description, description, location: 'Hull, MA',
    ...previous?.photos.find(photo => photo.src === src),
    src, thumbnail, width, height, originalFile: `hull/IMG_${id}.JPG`,
  })
}

if (previous) Object.assign(previous, collection)
else library.categories.push(collection)
await writeFile('public/library.json', JSON.stringify(library, null, 2) + '\n')
console.log(`Imported ${collection.photos.length} Hull photographs.`)

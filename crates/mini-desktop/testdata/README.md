# Test clips

Generated test patterns with a sine tone; no recorded material.

```
F="-f lavfi -i testsrc2=s=64x48:r=10:d=1 -f lavfi -i sine=d=1:r=22050"
ffmpeg $F -c:v libx264 -crf 40 -bf 0 -pix_fmt yuv420p -c:a aac -b:a 16k -metadata location="+51.5000-000.1000/" clip-location.mov
ffmpeg $F -c:v libx264 -crf 40 -bf 0 -pix_fmt yuv420p -c:a aac -b:a 16k -movflags use_metadata_tags -metadata location="+51.5000-000.1000/" clip-location.mp4
ffmpeg $F -c:v libx264 -crf 40 -bf 2 -pix_fmt yuv420p -c:a aac -b:a 16k clip-bframes.mp4
ffmpeg -f lavfi -i testsrc2=s=128x96:r=10:d=1 -c:v libx264 -bf 0 -pix_fmt yuv420p10le clip-10bit.mp4
ffmpeg -f lavfi -i testsrc2=s=32x24:r=2:d=1 two-frames.gif
ffmpeg -f lavfi -i testsrc2=s=32x24:r=2:d=1 -c:v libwebp_anim -lossless 1 -loop 0 two-frames.webp
```

'use strict';
import * as fs from 'fs';

// One private RAM file per writer. Resolve addresses at collection, not display time.
const dir = '/tmp/easywrt-activity/';
function windowFor(metric, hour, buckets) {
	if (!buckets) {
		try { buckets = json(fs.readfile(dir + metric + '.json', 1048576)); } catch (e) {}
	}
	if (type(buckets) != 'object') return {};
	for (let k, b in buckets)
		if (+k <= hour - 24 || +k > hour || type(b) != 'object') delete buckets[k];
	return buckets;
}

function writer(metric) {
	let buckets, hour, devices, lastFlush, generation;
	function syncDirectory() {
		let st = fs.lstat('/tmp/easywrt-activity');
		if (generation != st?.inode) {
			generation = st?.inode;
			buckets = null;
			lastFlush = null;
		}
		return st?.type == 'directory' && st.uid == fs.stat('/etc/easywrt-activity/enabled')?.uid;
	}
	function add(ip, app, at, value) {
		let h = int(at / 3600);
		if (!devices) {
			if (!syncDirectory()) return;
			hour = int(time() / 3600);
			devices = {};
			let f = fs.popen('/sbin/ip neigh show', 'r'), line;
			while (f && (line = f.read('line'))) {
				let m = match(line, /^(\S+) .*lladdr (([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}) /);
				if (m) devices[m[1]] = uc(m[2]);
			}
			if (f) f.close();
		}
		let mac = devices[ip];
		if (!mac || h <= hour - 24 || h > hour || length(app) > 96) return;
		buckets ??= windowFor(metric, hour);
		let bucket = buckets['' + h] ??= {}, key = mac + '|' + app;
		if (!exists(bucket, key) && length(bucket) >= 256) return;
		bucket[key] = (bucket[key] || 0) + value;
	}
	function flush() {
		devices = null;
		let now = int(time() / 3600), path = dir + metric + '.json';
		if (buckets) buckets = windowFor(metric, now, buckets);
		if (!syncDirectory() || (!buckets && (now == lastFlush || !fs.access(path)))) return;
		let data = sprintf('%J', buckets || windowFor(metric, now)), tmp = path + '.new';
		fs.unlink(tmp);
		// A clear replaces the directory. After this check it also removes the rename source.
		let inode = generation;
		if (fs.writefile(tmp, data) == length(data) && fs.chmod(tmp, 0o600) &&
		    syncDirectory() && generation == inode && fs.rename(tmp, path)) {
			buckets = null;
			lastFlush = now;
		} else fs.unlink(tmp);
	}
	return { add, flush };
}

function rank() {
	let scores = {}, hour = int(time() / 3600);
	for (let metric in ['requests', 'bytes']) {
		let totals = {}, sums = {};
		for (let k, b in windowFor(metric, hour)) {
			for (let key, value in b) {
				let mac = substr(key, 0, 17);
				if (type(value) != 'int' || value <= 0) continue;
				totals[mac] = (totals[mac] || 0) + value;
				sums[key] = (sums[key] || 0) + value;
			}
		}
		for (let key, value in sums) {
			let mac = substr(key, 0, 17), app = substr(key, 18);
			scores[mac] ??= {};
			scores[mac][app] = (scores[mac][app] || 0) + 0.5 * value / totals[mac];
		}
	}
	for (let mac, apps in scores) {
		let names = keys(apps);
		sort(names, (a, b) => apps[a] == apps[b] ? (a < b ? -1 : 1) : (apps[a] > apps[b] ? -1 : 1));
		scores[mac] = slice(names, 0, 3);
	}
	return scores;
}
return { writer, rank };

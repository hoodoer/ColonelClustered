package com.colonelclustered.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import com.colonelclustered.burp.tokenizers.Tokenizer;
import com.colonelclustered.burp.tokenizers.TokenizerFactory;
import org.apache.commons.math3.ml.clustering.Clusterable;
import org.apache.commons.math3.ml.distance.DistanceMeasure;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

public class ClusteringEngine {

    private static class TokenSetPoint implements Clusterable {
        private final int id;
        private final Set<Integer> tokenSet;
        private final int tokenSetHash;

        public TokenSetPoint(int id, Set<Integer> tokenSet) {
            this.id = id;
            this.tokenSet = tokenSet;
            this.tokenSetHash = tokenSet.hashCode();
        }

        public int getId() { return id; }
        public Set<Integer> getTokenSet() { return tokenSet; }
        public int getTokenSetHash() { return tokenSetHash; }
        @Override public double[] getPoint() { return new double[0]; }
    }

    private class JaccardDistance implements DistanceMeasure {
        @Override public double compute(double[] a, double[] b) { return 0; }
        public double distance(TokenSetPoint p1, TokenSetPoint p2) {
            return calculateJaccardDistance(p1.getTokenSet(), p2.getTokenSet());
        }
    }

    public static class IndexedHttpRequestResponse {
        private final HttpRequestResponse requestResponse;
        private final int originalIndex;
        public IndexedHttpRequestResponse(HttpRequestResponse r, int i) { this.requestResponse = r; this.originalIndex = i; }
        public HttpRequestResponse getRequestResponse() { return requestResponse; }
        public int getOriginalIndex() { return originalIndex; }
    }

    /** Thrown when deep analysis would need more heap than Burp has available. */
    public static class InsufficientMemoryException extends Exception {
        public InsufficientMemoryException(String message) { super(message); }
    }

    private static long toMegabytes(long bytes) {
        return Math.max(1, bytes / (1024 * 1024));
    }

    private final TokenizerFactory tokenizerFactory;
    private final MontoyaApi api;
    private final AtomicBoolean cancellationFlag = new AtomicBoolean(false);

    public ClusteringEngine(MontoyaApi api) {
        this.api = api;
        this.tokenizerFactory = new TokenizerFactory(api);
    }

    public void start() {
        cancellationFlag.set(false);
    }

    public void cancel() {
        cancellationFlag.set(true);
    }
    
    /**
     * Fast scan: DBSCAN with an automatically tuned epsilon. Every item ends up in exactly one
     * cluster; single-item groups are reported under cluster id -1 ("Outliers").
     *
     * @throws InterruptedException if {@link #cancel()} is called while the scan runs
     */
    public Map<Integer, List<IndexedHttpRequestResponse>> runFastClustering(List<HttpRequestResponse> requestResponses, Consumer<String> progressCallback) throws InterruptedException {
        if (requestResponses.size() < 2) { return Collections.emptyMap(); }

        progressCallback.accept("Step 1/4: Pre-processing...|5");
        PreprocessedData data = preprocessResponses(requestResponses);
        if (cancellationFlag.get()) throw new InterruptedException("Clustering cancelled during pre-processing.");
        api.logging().logToOutput("Found " + data.uniqueTokenSets.size() + " unique response bodies.");

        if (data.uniqueTokenSets.size() < 2) {
            return Collections.singletonMap(1, IntStream.range(0, requestResponses.size())
                .mapToObj(i -> new IndexedHttpRequestResponse(requestResponses.get(i), i))
                .collect(Collectors.toList()));
        }
        
        progressCallback.accept("Step 2/4: Auto-tuning...|15");
        List<TokenSetPoint> points = IntStream.range(0, data.uniqueTokenSets.size())
                .mapToObj(i -> new TokenSetPoint(i, data.uniqueTokenSets.get(i)))
                .collect(Collectors.toList());
        if (cancellationFlag.get()) throw new InterruptedException("Clustering cancelled during auto-tuning.");
        
        int minPts = 2;
        List<Double> kDistances = calculateKDistances(points, minPts);
        double epsilon = estimateEpsilonFromElbow(kDistances, api);
        if (cancellationFlag.get()) throw new InterruptedException("Clustering cancelled during auto-tuning.");

        progressCallback.accept("Step 3/4: Clustering (DBSCAN)...|20");
        DbscanResult result = dbscan(points, epsilon, minPts, new JaccardDistance(), (percent) -> {
            progressCallback.accept("Step 3/4: Clustering (DBSCAN)...|" + (20 + (int)(percent * 0.7)));
        });
        if (cancellationFlag.get()) throw new InterruptedException("Clustering cancelled during DBSCAN.");
        
        api.logging().logToOutput("DBSCAN finished with " + result.clusters.size() + " clusters.");

        progressCallback.accept("Step 4/4: Mapping results...|99");
        return mapResults(result, data, requestResponses);
    }

    private static class DbscanResult {
        final List<List<TokenSetPoint>> clusters;
        final List<TokenSetPoint> noise;
        DbscanResult(List<List<TokenSetPoint>> clusters, List<TokenSetPoint> noise) {
            this.clusters = clusters;
            this.noise = noise;
        }
    }

    private DbscanResult dbscan(List<TokenSetPoint> points, double epsilon, int minPts, JaccardDistance dist, Consumer<Integer> progressCallback) throws InterruptedException {
        List<List<TokenSetPoint>> clusters = new ArrayList<>();
        Map<TokenSetPoint, PointStatus> statusMap = new HashMap<>();
        int pointsProcessed = 0;

        for (TokenSetPoint point : points) {
            if (cancellationFlag.get()) {
                throw new InterruptedException("DBSCAN process cancelled by user.");
            }
            if (statusMap.containsKey(point)) {
                // Already placed in a cluster (or marked as noise) while an earlier cluster was
                // expanded. Seeding it again would put it in a second cluster.
                continue;
            }
            statusMap.put(point, PointStatus.VISITED);
            List<TokenSetPoint> neighbors = regionQuery(point, points, epsilon, dist);
            // A point is a core point if it has at least minPts - 1 neighbors (since the point itself is not in the list)
            if (neighbors.size() < minPts - 1) {
                statusMap.put(point, PointStatus.NOISE);
            } else {
                List<TokenSetPoint> newCluster = new ArrayList<>();
                expandCluster(point, neighbors, newCluster, points, epsilon, minPts, dist, statusMap);
                clusters.add(newCluster);
            }
            pointsProcessed++;
            int percent = (int)(100.0 * pointsProcessed / points.size());
            progressCallback.accept(percent);
        }
        
        List<TokenSetPoint> noisePoints = statusMap.entrySet().stream()
                .filter(e -> e.getValue() == PointStatus.NOISE)
                .map(Map.Entry::getKey)
                .collect(Collectors.toList());

        return new DbscanResult(clusters, noisePoints);
    }

    private void expandCluster(TokenSetPoint point, List<TokenSetPoint> neighbors, List<TokenSetPoint> cluster, List<TokenSetPoint> points, double epsilon, int minPts, JaccardDistance dist, Map<TokenSetPoint, PointStatus> statusMap) throws InterruptedException {
        cluster.add(point);
        statusMap.put(point, PointStatus.PART_OF_CLUSTER);

        for (int i = 0; i < neighbors.size(); i++) {
            if (cancellationFlag.get()) {
                throw new InterruptedException("DBSCAN process cancelled by user.");
            }
            TokenSetPoint currentNeighbor = neighbors.get(i);
            PointStatus pStatus = statusMap.get(currentNeighbor);

            if (pStatus == null) {
                statusMap.put(currentNeighbor, PointStatus.VISITED);
                List<TokenSetPoint> newNeighbors = regionQuery(currentNeighbor, points, epsilon, dist);
                if (newNeighbors.size() >= minPts) {
                    neighbors.addAll(newNeighbors);
                }
            }

            if (pStatus != PointStatus.PART_OF_CLUSTER) {
                statusMap.put(currentNeighbor, PointStatus.PART_OF_CLUSTER);
                cluster.add(currentNeighbor);
            }
        }
    }

    private List<TokenSetPoint> regionQuery(TokenSetPoint p, List<TokenSetPoint> points, double epsilon, JaccardDistance dist) {
        return points.parallelStream()
                .filter(other -> !cancellationFlag.get() && p != other && dist.distance(p, other) <= epsilon)
                .collect(Collectors.toList());
    }

    private enum PointStatus { VISITED, NOISE, PART_OF_CLUSTER }

    private PreprocessedData preprocessResponses(List<HttpRequestResponse> requestResponses) {
        Set<String> vocabulary = requestResponses.parallelStream().flatMap(reqResp -> tokenizerFactory.getTokenizer(reqResp.response()).tokenize(reqResp.response().body().getBytes()).stream()).collect(Collectors.toSet());
        final Map<String, Integer> vocabMap = new HashMap<>();
        int id = 0;
        for (String token : vocabulary) { vocabMap.put(token, id++); }
        // Identical bodies are grouped by the token set itself, not by its hash code: a Set<Integer>'s
        // hash code is the sum of its elements, so different bodies (e.g. the JSON key sets {a,d} and
        // {b,c}) can collide and would otherwise be merged as if they were the same response.
        final ConcurrentHashMap<Set<Integer>, List<Integer>> tokenSetToOriginalIndices = new ConcurrentHashMap<>();
        IntStream.range(0, requestResponses.size()).parallel().forEach(originalIndex -> {
            if (cancellationFlag.get()) return;
            HttpRequestResponse requestResponse = requestResponses.get(originalIndex);
            Set<String> stringTokens = tokenizerFactory.getTokenizer(requestResponse.response()).tokenize(requestResponse.response().body().getBytes());
            Set<Integer> intTokens = stringTokens.stream().map(vocabMap::get).collect(Collectors.toSet());
            tokenSetToOriginalIndices.computeIfAbsent(intTokens, k -> new CopyOnWriteArrayList<>()).add(originalIndex);
        });
        List<Set<Integer>> uniqueTokenSets = new ArrayList<>(tokenSetToOriginalIndices.keySet());
        return new PreprocessedData(uniqueTokenSets, tokenSetToOriginalIndices);
    }
    
    private static class PreprocessedData {
        final List<Set<Integer>> uniqueTokenSets;
        final Map<Set<Integer>, List<Integer>> tokenSetToOriginalIndices;
        PreprocessedData(List<Set<Integer>> u, Map<Set<Integer>, List<Integer>> originalIndices) {
            this.uniqueTokenSets = u; this.tokenSetToOriginalIndices = originalIndices;
        }
    }

    private List<Double> calculateKDistances(List<TokenSetPoint> points, int minPts) {
        List<TokenSetPoint> sample = points;
        if (points.size() > 500) {
            Collections.shuffle(sample, new Random(0));
            sample = sample.subList(0, 500);
        }
        JaccardDistance jaccard = new JaccardDistance();
        List<Double> kDistances = new ArrayList<>();
        for (TokenSetPoint p1 : sample) {
            List<Double> distances = new ArrayList<>();
            for (TokenSetPoint p2 : sample) if (p1 != p2) distances.add(jaccard.distance(p1, p2));
            Collections.sort(distances);
            if (distances.size() >= minPts - 1) kDistances.add(distances.get(minPts - 2));
        }
        Collections.sort(kDistances);
        return kDistances;
    }

    private double estimateEpsilonFromElbow(List<Double> kDistances, MontoyaApi api) {
        if (kDistances.isEmpty()) {
            return 0.5;
        }

        api.logging().logToOutput("Sorted k-distances: " + kDistances.stream().map(d -> String.format("%.4f", d)).collect(Collectors.joining(", ")));
        
        int elbowIndex = Kneedle.findElbowIndex(kDistances);

        double epsilon;
        if (elbowIndex != -1) {
            epsilon = kDistances.get(elbowIndex);
        } else {
            // Fallback if no elbow is found (e.g., list is too small or linear)
            epsilon = kDistances.get(kDistances.size() / 2); // A reasonable guess
        }

        api.logging().logToOutput("Automatically determined epsilon: " + String.format("%.4f", epsilon));
        return Math.max(epsilon, 0.001); // Ensure epsilon is not zero
    }
    
    private Map<Integer, List<IndexedHttpRequestResponse>> mapResults(DbscanResult result, PreprocessedData data, List<HttpRequestResponse> requestResponses) {
        Map<Integer, List<IndexedHttpRequestResponse>> finalClusteredResponses = new HashMap<>();
        List<IndexedHttpRequestResponse> outliers = new ArrayList<>();
        int clusterId = 1;

        result.clusters.sort(Comparator.comparingInt((List<TokenSetPoint> c) -> c.size()).reversed());

        for (List<TokenSetPoint> cluster : result.clusters) {
            List<IndexedHttpRequestResponse> fullClusterMembers = new ArrayList<>();
            for (TokenSetPoint point : cluster) {
                List<Integer> originalIndices = data.tokenSetToOriginalIndices.get(point.getTokenSet());
                if (originalIndices != null) {
                    for (int originalIndex : originalIndices) {
                        fullClusterMembers.add(new IndexedHttpRequestResponse(requestResponses.get(originalIndex), originalIndex));
                    }
                }
            }
            if (fullClusterMembers.size() == 1) {
                outliers.addAll(fullClusterMembers); // a cluster with a single item is an outlier
            } else {
                finalClusteredResponses.put(clusterId++, fullClusterMembers);
            }
        }
        
        for (TokenSetPoint point : result.noise) {
            List<Integer> originalIndices = data.tokenSetToOriginalIndices.get(point.getTokenSet());
            if (originalIndices == null) {
                continue;
            }
            List<IndexedHttpRequestResponse> identicalResponses = new ArrayList<>();
            for (int originalIndex : originalIndices) {
                identicalResponses.add(new IndexedHttpRequestResponse(requestResponses.get(originalIndex), originalIndex));
            }
            if (identicalResponses.size() == 1) {
                outliers.addAll(identicalResponses);
            } else {
                // Several identical responses that resemble nothing else form a cluster of their own,
                // as deep analysis already reports them, rather than a set of outliers.
                finalClusteredResponses.put(clusterId++, identicalResponses);
            }
        }

        if (!outliers.isEmpty()) {
            finalClusteredResponses.put(-1, outliers);
        }
        return finalClusteredResponses;
    }

    /**
     * Deep analysis: average-linkage hierarchical clustering over a full distance matrix.
     *
     * @throws InterruptedException        if {@link #cancel()} is called while the analysis runs
     * @throws InsufficientMemoryException if the distance matrix does not fit in the available heap
     */
    public Map<Integer, List<IndexedHttpRequestResponse>> runDeepClustering(List<HttpRequestResponse> requestResponses, Consumer<String> progressCallback) throws InterruptedException, InsufficientMemoryException {
        if (requestResponses.size() < 2) return Collections.emptyMap();
        progressCallback.accept("Preprocessing...|5");
        PreprocessedData data = preprocessResponses(requestResponses);
        if (cancellationFlag.get()) throw new InterruptedException("Clustering cancelled during pre-processing.");
        api.logging().logToOutput("Found " + data.uniqueTokenSets.size() + " unique response bodies.");
        int numUnique = data.uniqueTokenSets.size();

        Runtime runtime = Runtime.getRuntime();
        long maxMemory = runtime.maxMemory();
        long usedMemory = runtime.totalMemory() - runtime.freeMemory();
        long availableMemory = maxMemory - usedMemory;
        long requiredMemoryForMatrix = (long) numUnique * (long) numUnique * 8;

        if (requiredMemoryForMatrix > availableMemory * 0.5) {
            throw new InsufficientMemoryException(String.format(
                "Deep analysis of %,d unique responses needs about %,d MB for its distance matrix, but only %,d MB of heap is free. "
                + "Analyze fewer items, or start Burp with a larger maximum heap size.",
                numUnique, toMegabytes(requiredMemoryForMatrix), toMegabytes(availableMemory)));
        }

        double[][] distanceMatrix = new double[numUnique][numUnique];
        AtomicLong completedRows = new AtomicLong(0);
        AtomicBoolean lowMemory = new AtomicBoolean(false); // separate from user cancellation so the UI can tell them apart

        IntStream.range(0, numUnique).parallel().forEach(i -> {
            if (cancellationFlag.get() || lowMemory.get()) return;

            if (i % 100 == 0) {
                long currentUsedMemory = runtime.totalMemory() - runtime.freeMemory();
                if (maxMemory - currentUsedMemory < maxMemory * 0.1) {
                    lowMemory.set(true);
                }
            }

            for (int j = i + 1; j < numUnique; j++) {
                double dist = calculateJaccardDistance(data.uniqueTokenSets.get(i), data.uniqueTokenSets.get(j));
                distanceMatrix[i][j] = dist; distanceMatrix[j][i] = dist;
            }
            long rowsDone = completedRows.incrementAndGet();
            int percent = 5 + (int) (30.0 * rowsDone / numUnique);
            progressCallback.accept("Calculating distance matrix...|" + percent);
        });

        if (cancellationFlag.get()) throw new InterruptedException("Deep analysis cancelled by user.");
        if (lowMemory.get()) {
            throw new InsufficientMemoryException("Burp ran low on memory while computing the distance matrix, so deep analysis was stopped to keep Burp stable. "
                + "Analyze fewer items, or start Burp with a larger maximum heap size.");
        }
        List<Set<Integer>> bestClustering = findBestClustering(distanceMatrix, (status, percent) -> {
            progressCallback.accept(status + "|" + percent);
        });
        if (cancellationFlag.get()) throw new InterruptedException("Clustering cancelled during final clustering phase.");
        progressCallback.accept("Mapping results...|99");
        Map<Integer, List<IndexedHttpRequestResponse>> finalClusteredResponses = new HashMap<>();
        List<IndexedHttpRequestResponse> outliers = new ArrayList<>();
        int clusterId = 1;
        bestClustering.sort(Comparator.comparingInt((Set<Integer> s) -> s.size()).reversed());
        for (Set<Integer> uniqueCluster : bestClustering) {
            List<IndexedHttpRequestResponse> fullClusterMembers = new ArrayList<>();
            for (int uniqueIndex : uniqueCluster) {
                List<Integer> originalIndices = data.tokenSetToOriginalIndices.get(data.uniqueTokenSets.get(uniqueIndex));
                if (originalIndices != null) {
                    for (int originalIndex : originalIndices) {
                        fullClusterMembers.add(new IndexedHttpRequestResponse(requestResponses.get(originalIndex), originalIndex));
                    }
                }
            }
            if (fullClusterMembers.size() == 1 && bestClustering.size() > 1) {
                outliers.addAll(fullClusterMembers);
            } else {
                finalClusteredResponses.put(clusterId++, fullClusterMembers);
            }
        }
        if (!outliers.isEmpty()) {
            finalClusteredResponses.put(-1, outliers);
        }
        return finalClusteredResponses;
    }

    private double calculateJaccardDistance(Set<Integer> set1, Set<Integer> set2) {
        if (set1.isEmpty() && set2.isEmpty()) return 0.0;
        Set<Integer> intersection = new HashSet<>(set1);
        intersection.retainAll(set2);
        Set<Integer> union = new HashSet<>(set1);
        union.addAll(set2);
        if (union.isEmpty()) return 0.0;
        return 1.0 - ((double) intersection.size() / union.size());
    }
    
    private List<Set<Integer>> findBestClustering(double[][] distanceMatrix, BiConsumer<String, Integer> progressCallback) throws InterruptedException {
        List<Set<Integer>> clusters = new ArrayList<>();
        for (int i = 0; i < distanceMatrix.length; i++) {
            clusters.add(new HashSet<>(Collections.singletonList(i)));
        }
        if (clusters.size() <= 1) return clusters;

        List<Set<Integer>> originalClusters = clusters.stream().map(HashSet::new).collect(Collectors.toList());
        List<Double> mergeDistances = new ArrayList<>();
        List<List<Set<Integer>>> clusterHistory = new ArrayList<>();

        int totalMerges = clusters.size() - 1;
        int mergesCompleted = 0;
        while (clusters.size() > 1) {
            if (cancellationFlag.get()) throw new InterruptedException("Clustering cancelled during merge phase.");
            double minDistance = Double.MAX_VALUE;
            int c1Idx = -1, c2Idx = -1;
            for (int i = 0; i < clusters.size(); i++) {
                for (int j = i + 1; j < clusters.size(); j++) {
                    double currentMinClusterDistance = findAverageClusterDistance(clusters.get(i), clusters.get(j), distanceMatrix);
                    if (currentMinClusterDistance < minDistance) {
                        minDistance = currentMinClusterDistance; c1Idx = i; c2Idx = j;
                    }
                }
            }
            if (c1Idx != -1) {
                mergeDistances.add(minDistance);
                Set<Integer> merged = new HashSet<>(clusters.get(c1Idx));
                merged.addAll(clusters.get(c2Idx));
                clusters.remove(c2Idx); clusters.remove(c1Idx);
                clusters.add(merged);

                clusterHistory.add(clusters.stream().map(HashSet::new).collect(Collectors.toList()));

                mergesCompleted++;
                int percent = 35 + (int)(60.0 * mergesCompleted / totalMerges);
                progressCallback.accept("Clustering...", percent);
            } else {
                break;
            }
        }

        if (mergeDistances.isEmpty()) {
            return originalClusters;
        }

        double maxJump = 0;
        int bestCutIndex = -1;
        for (int i = 0; i < mergeDistances.size() - 1; i++) {
            double jump = mergeDistances.get(i + 1) - mergeDistances.get(i);
            if (jump > maxJump) { maxJump = jump; bestCutIndex = i; }
        }

        double optimalThreshold = (bestCutIndex != -1) ? mergeDistances.get(bestCutIndex) + 0.0001 : mergeDistances.get(mergeDistances.size() - 1) + 0.0001;
        api.logging().logToOutput("Automatically determined merge threshold: " + String.format("%.4f", optimalThreshold));

        if (distanceMatrix.length == 2 && distanceMatrix[0][1] > 0.1) {
             api.logging().logToOutput("Sanity check triggered: Forcing two clusters for high-distance pair.");
             return originalClusters;
        }

        if (bestCutIndex != -1) {
            return clusterHistory.get(bestCutIndex);
        } else {
            // No significant jump, fall back to a single cluster if distances are close.
            // This is the state after the last merge.
            return clusterHistory.get(clusterHistory.size() - 1);
        }
    }

    private double findAverageClusterDistance(Set<Integer> c1, Set<Integer> c2, double[][] distanceMatrix) {
        double totalDistance = 0;
        int pairCount = 0;
        for (int p1 : c1) {
            for (int p2 : c2) {
                totalDistance += distanceMatrix[p1][p2];
                pairCount++;
            }
        }
        return pairCount > 0 ? totalDistance / pairCount : Double.MAX_VALUE;
    }
}